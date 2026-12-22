/**
 * The MCP bridge for the official Filesystem MCP server.
 *
 * Only tools listed in POLICIES are offered to the AI (allow-list). For every
 * call Outpost, not the MCP server, is the barrier:
 *   1. every path argument goes through the PathGuard and is replaced by the
 *      resolved absolute path, so the server acts on exactly what was checked;
 *   2. writes need an allowed file type and a size under the limit;
 *   3. writes get a preview (diff, overwrite warning) for the approval card;
 *   4. output is cleaned (local paths, protected names, secrets, size).
 * The server's own allowed-folder check is a second barrier, not the only one.
 */
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { createTwoFilesPatch } from "diff";
import { z } from "zod";
import { criticalPath } from "../access.js";
import type { PathGuard } from "../guard.js";
import type { Risk } from "../permissions.js";
import type { AgentTool, ToolPreview, ToolResult } from "../tools.js";
import { McpServer, type McpToolInfo } from "./client.js";
import { cap, dropProtectedLines, dropProtectedTree, hasProtectedSegment, redactSecrets, relativizePaths, shownPath } from "./sanitize.js";

function isInsideRoot(root: string, p: string) {
  const rel = path.relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export type FilesystemLimits = {
  /** File types the agent may create or change. */
  writeExtensions: string[];
  /** Largest text the agent may write in one call. */
  maxWriteBytes: number;
};

/** "*": any type of text file (the default since step 8); an admin may narrow it to a list. */
export const DEFAULT_LIMITS: FilesystemLimits = {
  writeExtensions: ["*"],
  maxWriteBytes: 1_000_000,
};

/** Whether a file of this name may be written under the list ("*" allows every type). */
export function extensionAllowed(list: string[], file: string): boolean {
  if (list.includes("*")) return true;
  return list.includes(path.extname(file).slice(1).toLowerCase());
}

type Kind = "read" | "write";
type Output = "text" | "listing" | "tree" | "content";

type Policy = {
  kind: Kind;
  /** Argument names holding a single path. */
  paths: string[];
  /** Argument names holding a list of paths. */
  pathLists?: string[];
  /** Arguments that are globs, not paths. */
  globs?: string[];
  /** Arguments the AI may not set (we set them ourselves). */
  hide?: string[];
  output: Output;
  /** Text describing the action, for the approval card. */
  action?: string;
  /** What the AI is told: Outpost's own short words, not the server's long description. */
  brief: string;
};

/**
 * The tools offered, and how each is checked. Anything not listed is not offered:
 * - read_file: deprecated duplicate of read_text_file
 * - read_media_file: binary base64, large, not needed
 * - list_allowed_directories: would reveal the real local path
 * - delete_file, delete_directory: delete is not in the MVP
 */
const POLICIES: Record<string, Policy> = {
  read_text_file: { kind: "read", paths: ["path"], output: "content", brief: "Read a text file; head/tail = only the first/last N lines." },
  read_multiple_files: { kind: "read", paths: [], pathLists: ["paths"], output: "content", brief: "Read several text files at once." },
  list_directory: { kind: "read", paths: ["path"], output: "listing", brief: "List a folder's entries, marked [FILE] or [DIR]." },
  list_directory_with_sizes: { kind: "read", paths: ["path"], output: "listing", brief: "List a folder with file sizes; sortBy name or size." },
  directory_tree: {
    kind: "read",
    paths: ["path"],
    globs: ["excludePatterns"],
    output: "tree",
    brief: "A folder and everything below it as a JSON tree; depth limits it.",
  },
  search_files: {
    kind: "read",
    paths: ["path"],
    globs: ["pattern", "excludePatterns"],
    output: "listing",
    brief: "Find files and folders by NAME (not content): glob pattern relative to path, e.g. *.py or **/*.md.",
  },
  get_file_info: { kind: "read", paths: ["path"], output: "text", brief: "Size, dates and type of a file or folder." },
  create_directory: { kind: "write", paths: ["path"], output: "text", action: "Create folder", brief: "Create a folder (and missing parents)." },
  write_file: { kind: "write", paths: ["path"], output: "text", action: "Write file", brief: "Create a file, or replace all of its content." },
  append_file: { kind: "write", paths: ["path"], output: "text", action: "Append to file", brief: "Add text to the end of a file (no newline added)." },
  edit_file: {
    kind: "write",
    paths: ["path"],
    hide: ["dryRun"],
    output: "text",
    action: "Edit file",
    brief: "Change parts of a file: each edit replaces the first exact match of oldText with newText, in order.",
  },
  move_file: { kind: "write", paths: ["source", "destination"], output: "text", action: "Move or rename", brief: "Move or rename a file or folder; fails if the destination exists." },
  copy_file: { kind: "write", paths: ["source", "destination"], output: "text", action: "Copy file", brief: "Copy one file; fails if the destination exists." },
};

export const OFFERED_TOOLS = Object.keys(POLICIES);

/** Larger files are not read into the conversation. */
const MAX_READ_BYTES = 2_000_000;

/** After relativizing, anything still absolute points outside the allowed folder. */
const ABSOLUTE = /(^|[\s"'[(])([a-zA-Z]:[\\/]|\\\\|\/(?:home|etc|usr|var|root|tmp|Users|mnt|opt)\b)/;

/**
 * Start the Filesystem MCP server from the locally installed, pinned package (no npx).
 * `roots` are the folders it may reach: the working folder, or the server's whole scope.
 */
export function filesystemServer(roots: string | string[], log?: (line: string) => void, cwd?: string): McpServer {
  const list = Array.isArray(roots) ? roots : [roots];
  const require = createRequire(import.meta.url);
  const entry = require.resolve("@modelcontextprotocol/server-filesystem/dist/index.js");
  return new McpServer({ name: "filesystem", command: process.execPath, args: [entry, ...list], cwd: cwd ?? list[0]!, log });
}

type Checked =
  | { args: Record<string, unknown>; shown: Record<string, string>; written: string[]; read: string[] }
  | { error: string };

/** A glob may not climb out or be absolute. */
function badGlob(g: string): string | null {
  if (path.isAbsolute(g) || /^[a-zA-Z]:/.test(g) || g.startsWith("\\\\")) return "absolute patterns are not allowed";
  if (g.split(/[\\/]/).includes("..")) return "patterns may not contain ..";
  return null;
}

export class FilesystemBridge {
  constructor(
    private readonly server: McpServer,
    private readonly guard: PathGuard,
    private readonly limits: FilesystemLimits = DEFAULT_LIMITS,
  ) {}

  /** Build Outpost tools from the server's own tool list, filtered by the policies. */
  async tools(): Promise<AgentTool[]> {
    const listed = await this.server.listTools();
    return listed.filter((t) => POLICIES[t.name]).map((t) => this.wrap(t, POLICIES[t.name]!));
  }

  close() {
    return this.server.close();
  }

  private wrap(info: McpToolInfo, policy: Policy): AgentTool {
    // The AI sees the server's own schema, minus the arguments we control.
    const schema = structuredClone(info.inputSchema) as { properties?: Record<string, unknown>; required?: string[]; $schema?: string };
    delete schema.$schema;
    for (const h of policy.hide ?? []) {
      delete schema.properties?.[h];
      schema.required = schema.required?.filter((r) => r !== h);
    }
    const allowedKeys = new Set(Object.keys(schema.properties ?? {}));
    const base = z.fromJSONSchema(schema as never) as z.ZodType;
    const input = base.superRefine((v, ctx) => {
      for (const k of Object.keys((v ?? {}) as object)) {
        if (!allowedKeys.has(k)) ctx.addIssue({ code: "custom", message: `unknown argument "${k}"` });
      }
    });

    return {
      name: info.name,
      description: policy.brief,
      input,
      writes: policy.kind === "write",
      preview: policy.kind === "write" ? (args) => this.preview(info.name, policy, args as Record<string, unknown>) : undefined,
      run: (args) => this.run(info.name, policy, args as Record<string, unknown>),
    };
  }

  /** Guard every path; replace each with its resolved absolute form. */
  private async check(name: string, policy: Policy, raw: Record<string, unknown>): Promise<Checked> {
    const args: Record<string, unknown> = { ...raw };
    const shown: Record<string, string> = {};
    const written: string[] = [];
    const read: string[] = [];
    for (const h of policy.hide ?? []) delete args[h];

    for (const key of policy.paths) {
      const v = args[key];
      if (typeof v !== "string") continue;
      // copy_file only reads its source; every other path of a write tool is changed.
      const writes = policy.kind === "write" && !(name === "copy_file" && key === "source");
      const verdict = await this.guard.check(v, writes);
      if (!verdict.ok) return { error: `${key}: ${verdict.reason}` };
      (writes ? written : read).push(verdict.resolved);
      if (policy.kind === "write" && verdict.resolved === this.guard.root && name !== "create_directory") {
        return { error: `${key}: the allowed folder itself cannot be changed` };
      }
      args[key] = verdict.resolved;
      shown[key] = shownPath(this.guard.root, verdict.resolved);
    }
    for (const key of policy.pathLists ?? []) {
      const list = args[key];
      if (!Array.isArray(list)) continue;
      if (list.length > 20) return { error: `${key}: at most 20 paths at once` };
      const out: string[] = [];
      for (const p of list) {
        const verdict = await this.guard.check(String(p));
        if (!verdict.ok) return { error: `${key}: ${String(p)}: ${verdict.reason}` };
        out.push(verdict.resolved);
        read.push(verdict.resolved);
      }
      args[key] = out;
      shown[key] = out.map((p) => shownPath(this.guard.root, p)).join(", ");
    }
    for (const key of policy.globs ?? []) {
      const v = args[key];
      for (const g of Array.isArray(v) ? v : typeof v === "string" ? [v] : []) {
        const bad = badGlob(String(g));
        if (bad) return { error: `${key}: ${bad}` };
      }
    }

    if (policy.output === "content") {
      const files = [args.path, ...((args.paths as string[] | undefined) ?? [])].filter((p): p is string => typeof p === "string");
      for (const f of files) {
        const size = await fs.stat(f).then((s) => s.size, () => 0);
        if (size > MAX_READ_BYTES) return { error: `${shownPath(this.guard.root, f)} is larger than ${MAX_READ_BYTES / 1_000_000} MB` };
      }
    }

    if (policy.kind === "write") {
      const target = (args.destination ?? args.path) as string | undefined;
      const isDirOp = name === "create_directory" || (name === "move_file" && (await isDirectory(args.source as string)));
      if (target && !isDirOp && !extensionAllowed(this.limits.writeExtensions, target)) {
        const ext = path.extname(target).slice(1).toLowerCase();
        return { error: `file type ".${ext || "(none)"}" may not be written; allowed: ${this.limits.writeExtensions.join(", ")}` };
      }
      const content = typeof args.content === "string" ? args.content : undefined;
      if (content !== undefined && Buffer.byteLength(content) > this.limits.maxWriteBytes) {
        return { error: `content is larger than ${this.limits.maxWriteBytes} bytes` };
      }
      if (name === "edit_file") {
        const edits = JSON.stringify(args.edits ?? []);
        if (Buffer.byteLength(edits) > this.limits.maxWriteBytes) return { error: "edits are too large" };
      }
    }
    return { args, shown, written, read };
  }

  /** Where the change lands decides its risk: a critical place always asks, outside the working folder is risky. */
  private placement(written: string[]): { risk?: Risk; note?: string } {
    for (const p of written) {
      const what = criticalPath(p);
      if (what) return { risk: "critical", note: `Always asks: this changes ${what} (${p}).` };
    }
    const outside = written.filter((p) => !isInsideRoot(this.guard.root, p));
    if (outside.length) return { risk: "risky", note: `Outside the working folder: ${outside.join(", ")}.` };
    return {};
  }

  private async preview(name: string, policy: Policy, raw: Record<string, unknown>): Promise<ToolPreview> {
    const c = await this.check(name, policy, raw);
    if ("error" in c) return { ok: false, reason: c.error };
    const place = this.placement(c.written);
    const p = await this.describe(name, policy, c);
    if (!p.ok) return p;
    return {
      ...p,
      risk: place.risk,
      warning: [place.note, p.warning].filter(Boolean).join(" ") || undefined,
      subjects: { writes: c.written, reads: c.read },
    };
  }

  private async describe(name: string, policy: Policy, c: Exclude<Checked, { error: string }>): Promise<ToolPreview> {
    const { args, shown } = c;
    const action = policy.action ?? name;
    const root = this.guard.root;

    switch (name) {
      case "create_directory": {
        const exists = await isDirectory(args.path as string);
        return { ok: true, action, target: shown.path!, warning: exists ? "Already exists: nothing will change." : undefined };
      }
      case "write_file": {
        const before = await readIfFile(args.path as string);
        const after = String(args.content ?? "");
        if (before === null) {
          return { ok: true, action: "Create file", target: shown.path!, detail: previewText(after) };
        }
        const diff = createTwoFilesPatch(shown.path!, shown.path!, before, after, "current", "after this change");
        return {
          ok: true,
          action: "Overwrite file",
          target: shown.path!,
          warning: `Replaces the whole existing file (${Buffer.byteLength(before)} bytes).`,
          detail: cap(redactSecrets(diff).text, 8_000),
        };
      }
      case "append_file": {
        const exists = (await readIfFile(args.path as string)) !== null;
        return {
          ok: true,
          action,
          target: shown.path!,
          warning: exists ? undefined : "The file does not exist yet: it will be created.",
          detail: previewText(String(args.content ?? "")),
        };
      }
      case "edit_file": {
        // Ask the server for the exact diff without changing anything.
        const dry = await this.server.callTool("edit_file", { ...args, dryRun: true });
        const text = relativizePaths(dry.text, root);
        if (dry.isError) return { ok: false, reason: cap(text, 300) };
        return { ok: true, action, target: shown.path!, detail: cap(redactSecrets(text).text, 8_000) };
      }
      case "move_file":
      case "copy_file": {
        if (await exists(args.destination as string)) return { ok: false, reason: `destination already exists: ${shown.destination}` };
        if (!(await exists(args.source as string))) return { ok: false, reason: `source does not exist: ${shown.source}` };
        return { ok: true, action, target: `${shown.source}  →  ${shown.destination}` };
      }
      default:
        return { ok: true, action, target: Object.values(shown).join(", ") || "." };
    }
  }

  private async run(name: string, policy: Policy, raw: Record<string, unknown>): Promise<ToolResult> {
    const c = await this.check(name, policy, raw);
    if ("error" in c) return { ok: false, text: `Refused: ${c.error}.` };
    const args = name === "edit_file" ? { ...c.args, dryRun: false } : c.args;

    let res;
    try {
      res = await this.server.callTool(name, args);
    } catch (err) {
      return { ok: false, text: `The file tool failed (${String(err).includes("crash") ? "server keeps crashing" : "no answer"}).` };
    }
    return { ok: !res.isError, text: this.clean(policy.output, res.text) };
  }

  private clean(output: Output, raw: string): string {
    let text = relativizePaths(raw, this.guard.root);
    const notes: string[] = [];
    if (output === "listing") {
      const r = dropProtectedLines(text);
      const lines = r.text.split("\n");
      // With broad access (a scope) the rest of the system may be listed; without one, only the folder.
      const inside = this.guard.scope ? lines : lines.filter((l) => !ABSOLUTE.test(l));
      text = inside.join("\n");
      const outside = lines.length - inside.length;
      if (r.hidden) notes.push(`${r.hidden} protected entr${r.hidden === 1 ? "y" : "ies"} hidden`);
      if (outside) notes.push(`${outside} entr${outside === 1 ? "y" : "ies"} outside the folder hidden`);
    } else if (output === "tree") {
      const r = dropProtectedTree(text);
      text = r.text;
      if (r.hidden) notes.push(`${r.hidden} protected entr${r.hidden === 1 ? "y" : "ies"} hidden`);
    }
    const s = redactSecrets(text);
    if (s.redacted) notes.push(`${s.redacted} secret${s.redacted === 1 ? "" : "s"} redacted`);
    text = cap(s.text);
    return notes.length ? `${text}\n(${notes.join("; ")})` : text;
  }
}

async function exists(p: string) {
  return fs.stat(p).then(
    () => true,
    () => false,
  );
}
async function isDirectory(p: string) {
  return fs.stat(p).then(
    (s) => s.isDirectory(),
    () => false,
  );
}
async function readIfFile(p: string): Promise<string | null> {
  try {
    const s = await fs.stat(p);
    if (!s.isFile()) return null;
    return await fs.readFile(p, "utf8");
  } catch {
    return null;
  }
}
function previewText(s: string) {
  return cap(redactSecrets(s).text, 4_000);
}


