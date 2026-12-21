/**
 * Extra MCP servers (from mcp.json), offered through a policy.
 *
 * A server's own tool list and its "read only" labels are not trusted. A tool
 * is offered only if the policy names it, and only if the policy says what
 * every one of its text arguments is:
 * - paths: checked by the workspace's guard and replaced by the resolved path;
 * - repoPaths: paths that must be a git repository's top folder, with a real
 *   .git folder inside the workspace (not a .git file pointing elsewhere);
 * - refs: git-style names (branches, commits, ranges), never starting with "-"
 *   and never "rev:path" (that would read any file in the history, .env included);
 * - text: short free text, never starting with "-".
 * An argument the policy does not cover makes the tool unavailable.
 *
 * Only read tools for now: tools that change things would need approval,
 * previews and undo, which this bridge does not do yet.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { PathGuard } from "../guard.js";
import type { AgentTool, ToolResult } from "../tools.js";
import type { McpServer, McpToolInfo } from "./client.js";
import { cap, hasProtectedSegment, redactSecrets, relativizePaths } from "./sanitize.js";

export const ToolPolicy = z
  .object({
    paths: z.array(z.string()).default([]),
    repoPaths: z.array(z.string()).default([]),
    refs: z.array(z.string()).default([]),
    text: z.array(z.string()).default([]),
    /** Largest value allowed for a number argument. */
    max: z.record(z.string(), z.number()).default({}),
    /** Arguments the AI may not set. */
    hide: z.array(z.string()).default([]),
    /** How output is cleaned: diff drops the sections of files with protected names; listing drops every line naming one. */
    output: z.enum(["text", "listing", "diff"]).default("text"),
    writes: z
      .literal(false, { error: "Tools that change things are not supported for extra MCP servers yet; leave them out." })
      .default(false),
  })
  .strict();
export type ToolPolicy = z.infer<typeof ToolPolicy>;

const REF = /^(?!-)[A-Za-z0-9._/@{}~^+-]{1,200}$/;
const MAX_TEXT = 100;

type JsonSchema = { type?: string | string[]; anyOf?: JsonSchema[]; items?: JsonSchema; properties?: Record<string, JsonSchema>; required?: string[] };

/** The JSON types an argument may take. */
function typesOf(s: JsonSchema | undefined): Set<string> {
  const out = new Set<string>();
  if (!s) return out;
  for (const t of Array.isArray(s.type) ? s.type : s.type ? [s.type] : []) out.add(t);
  for (const a of s.anyOf ?? []) for (const t of typesOf(a)) out.add(t);
  return out;
}

/** Why a policy can't be applied to the tool the server lists, or null. */
export function policyProblem(info: McpToolInfo, policy: ToolPolicy): string | null {
  const props = (info.inputSchema as JsonSchema).properties ?? {};
  const covered = new Set([...policy.paths, ...policy.repoPaths, ...policy.refs, ...policy.text, ...policy.hide]);
  for (const k of covered) if (!(k in props)) return `the policy names "${k}", which the tool does not have`;
  for (const [k, schema] of Object.entries(props)) {
    if (covered.has(k)) continue;
    const types = typesOf(schema);
    types.delete("null");
    const plain = [...types].every((t) => t === "integer" || t === "number" || t === "boolean");
    if (!types.size || !plain) return `the policy does not say what the argument "${k}" is`;
  }
  return null;
}

export class PolicyBridge {
  constructor(
    private readonly server: McpServer,
    private readonly guard: PathGuard,
    private readonly policies: Record<string, ToolPolicy>,
    private readonly log?: (line: string) => void,
  ) {}

  /** The server's tools that a policy covers fully. */
  async tools(): Promise<AgentTool[]> {
    const listed = await this.server.listTools();
    const out: AgentTool[] = [];
    for (const info of listed) {
      const policy = this.policies[info.name];
      if (!policy) continue;
      const problem = policyProblem(info, policy);
      if (problem) {
        this.log?.(`[${this.server.name}] not offering ${info.name}: ${problem}`);
        continue;
      }
      out.push(this.wrap(info, policy));
    }
    for (const name of Object.keys(this.policies)) {
      if (!listed.some((t) => t.name === name)) this.log?.(`[${this.server.name}] the policy names ${name}, which the server does not have`);
    }
    return out;
  }

  close() {
    return this.server.close();
  }

  private wrap(info: McpToolInfo, policy: ToolPolicy): AgentTool {
    const schema = structuredClone(info.inputSchema) as JsonSchema & { $schema?: string };
    delete schema.$schema;
    for (const h of policy.hide) {
      delete schema.properties?.[h];
      schema.required = schema.required?.filter((r) => r !== h);
    }
    const allowedKeys = new Set(Object.keys(schema.properties ?? {}));
    const input = (z.fromJSONSchema(schema as never) as z.ZodType).superRefine((v, ctx) => {
      for (const k of Object.keys((v ?? {}) as object)) {
        if (!allowedKeys.has(k)) ctx.addIssue({ code: "custom", message: `unknown argument "${k}"` });
      }
    });
    return {
      name: info.name,
      description: (info.description ?? info.name).slice(0, 600),
      input,
      writes: false,
      run: (args) => this.run(info.name, policy, args as Record<string, unknown>),
    };
  }

  /** Check and rewrite the arguments, or say why not. */
  private async check(policy: ToolPolicy, raw: Record<string, unknown>): Promise<{ args: Record<string, unknown> } | { error: string }> {
    const args: Record<string, unknown> = { ...raw };
    for (const h of policy.hide) delete args[h];

    for (const key of [...policy.paths, ...policy.repoPaths]) {
      const v = args[key];
      if (v === undefined || v === null) continue;
      if (typeof v !== "string") return { error: `${key}: expected a path` };
      const verdict = await this.guard.check(v || ".");
      if (!verdict.ok) return { error: `${key}: ${verdict.reason}` };
      if (policy.repoPaths.includes(key)) {
        const git = path.join(verdict.resolved, ".git");
        const stat = await fs.lstat(git).catch(() => null);
        if (!stat?.isDirectory()) return { error: `${key}: not the top folder of a git repository` };
      }
      args[key] = verdict.resolved;
    }
    for (const key of policy.refs) {
      const v = args[key];
      if (v === undefined || v === null || v === "") continue;
      if (typeof v !== "string" || !REF.test(v)) {
        return { error: `${key}: use a branch, tag or commit name (letters, digits, . _ / - ~ ^ @); no spaces, no leading "-", no ":"` };
      }
    }
    for (const key of policy.text) {
      const v = args[key];
      if (v === undefined || v === null) continue;
      if (typeof v !== "string" || v.length > MAX_TEXT || v.trimStart().startsWith("-")) {
        return { error: `${key}: short text only, not starting with "-"` };
      }
    }
    for (const [key, max] of Object.entries(policy.max)) {
      const v = args[key];
      if (typeof v === "number" && v > max) args[key] = max;
    }
    return { args };
  }

  private async run(name: string, policy: ToolPolicy, raw: Record<string, unknown>): Promise<ToolResult> {
    const c = await this.check(policy, raw);
    if ("error" in c) return { ok: false, text: `Refused: ${c.error}.` };
    let res;
    try {
      res = await this.server.callTool(name, c.args);
    } catch (err) {
      return { ok: false, text: `The ${this.server.name} tool failed (${String(err).includes("crash") ? "server keeps crashing" : "no answer"}).` };
    }
    return { ok: !res.isError, text: clean(policy.output, res.text, this.guard.root) };
  }
}

/** Relative paths, no protected files, no secrets, limited length. */
export function clean(output: ToolPolicy["output"], raw: string, root: string): string {
  let text = relativizePaths(raw, root);
  const notes: string[] = [];
  if (output === "diff") {
    const r = dropProtectedDiff(text);
    text = r.text;
    if (r.hidden) notes.push(`changes to ${r.hidden} protected file${r.hidden === 1 ? "" : "s"} hidden`);
  }
  if (output === "listing") {
    const r = dropLinesNamingProtected(text);
    text = r.text;
    if (r.hidden) notes.push(`${r.hidden} protected entr${r.hidden === 1 ? "y" : "ies"} hidden`);
  }
  const s = redactSecrets(text);
  if (s.redacted) notes.push(`${s.redacted} secret${s.redacted === 1 ? "" : "s"} redacted`);
  text = cap(s.text);
  return notes.length ? `${text}\n(${notes.join("; ")})` : text;
}

/** Drop every line with a word that is, or runs through, a protected name (".env", "keys/id_rsa", "a/.git/config"). */
export function dropLinesNamingProtected(text: string): { text: string; hidden: number } {
  let hidden = 0;
  const kept = text.split("\n").filter((line) => {
    const bad = line
      .split(/[\s"'`:,;()<>=]+|->/)
      .some((word) => word && hasProtectedSegment(word));
    if (bad) hidden++;
    return !bad;
  });
  return { text: kept.join("\n"), hidden };
}

/**
 * Drop the parts of a diff that belong to protected files. Handles git's own
 * format ("diff --git a/x b/x") and the "--- a/x / +++ b/x" form some tools print.
 */
export function dropProtectedDiff(text: string): { text: string; hidden: number } {
  const lines = text.split("\n");
  const out: string[] = [];
  let hidden = 0;
  let skipping = false;
  // Once git's own headers are seen, only they start a file: a removed line "-- x"
  // followed by an added "++ y" must not be taken for a header.
  let gitFormat = false;
  const isProtected = (p: string) => hasProtectedSegment(p.replace(/^"|"$/g, "").replace(/^[ab]\//, ""));

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith("diff --git ")) {
      const m = /^diff --git (.+?) (b\/.+)$/.exec(line);
      skipping = m ? isProtected(m[1]!) || isProtected(m[2]!) : hasProtectedSegment(line);
      if (skipping) hidden++;
      gitFormat = true;
    } else if (!gitFormat && /^--- (a\/|\/dev\/null)/.test(line) && /^\+\+\+ (b\/|\/dev\/null)/.test(lines[i + 1] ?? "")) {
      const a = line.slice(4).trim();
      const b = lines[i + 1]!.slice(4).trim();
      skipping = isProtected(a) || isProtected(b);
      if (skipping) hidden++;
    }
    if (!skipping) out.push(line);
  }
  return { text: out.join("\n"), hidden };
}
