/**
 * Outpost's tools. The AI only names a tool and its arguments in JSON; the
 * code here runs it, on this machine, after the guard has checked it.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { isProtectedName, type PathGuard } from "./guard.js";
import type { Risk } from "./permissions.js";
import type { Subjects } from "./rules.js";

export type ToolResult = {
  ok: boolean;
  text: string;
  /** From command tools: the agent's own record of the run, for proof when the task finishes. */
  command?: import("./long-tasks.js").CommandRecord;
  /** Ends the task after this result, with this message to the user (e.g. a failed command that had already deleted something). */
  stopTask?: string;
};

/**
 * What a write would actually do, worked out by our code (not the AI's words),
 * for the approval prompt. `refused` means the guard would block it anyway.
 */
export type ToolPreview =
  | {
      ok: true;
      action: string;
      target: string;
      warning?: string;
      /** The exact change: a diff, or the content to be written. */
      detail?: string;
      /** When the call's risk depends on where it acts (outside the working folder, a critical place). */
      risk?: Risk;
      /** What the action touches, for the admins' allow / ask / deny rules. */
      subjects?: Subjects;
    }
  | { ok: false; reason: string };

/** Given to a tool while it runs: Stop, and a way to show output as it comes. */
export type ToolContext = { signal?: AbortSignal; output?(text: string): void };

export type AgentTool<S extends z.ZodType = z.ZodType> = {
  name: string;
  description: string;
  input: S;
  /** Changes something on disk: needs approval when approvals are on. */
  writes: boolean;
  /** For writes: describe the real effect before approval. */
  preview?(args: z.infer<S>): Promise<ToolPreview>;
  /** For tools whose risk depends on the call (commands): judged by fixed rules, never by the AI. */
  risk?(args: z.infer<S>): Risk;
  run(args: z.infer<S>, ctx?: ToolContext): Promise<ToolResult>;
};

export function defineTool<S extends z.ZodType>(t: AgentTool<S>): AgentTool<S> {
  return t;
}

/** Path relative to the allowed folder, for messages to the AI (no local paths leak out). */
function shown(guard: PathGuard, resolved: string) {
  return shownFor(guard.root, resolved);
}

/** Inside the working folder: relative to it. Outside: the full path. */
export function shownFor(root: string, resolved: string): string {
  const rel = path.relative(root, resolved);
  if (rel === "") return ".";
  return rel.startsWith("..") || path.isAbsolute(rel) ? resolved : rel;
}

export function createFolderTool(guard: PathGuard) {
  return defineTool({
    name: "create_folder",
    description:
      "Create a folder and any missing parent folders. The path is relative to the allowed folder.",
    input: z.object({
      path: z.string().min(1).max(1024).describe("Folder to create, e.g. Research or reports/2026"),
    }).strict(),
    writes: true,
    async preview({ path: requested }) {
      const verdict = await guard.check(requested, true);
      if (!verdict.ok) return { ok: false, reason: verdict.reason };
      if (verdict.outside) return { ok: false, reason: "this tool works only inside the working folder" };
      const exists = await fs
        .stat(verdict.resolved)
        .then(() => true)
        .catch(() => false);
      return {
        ok: true,
        action: "Create folder",
        target: shown(guard, verdict.resolved),
        warning: exists ? "Already exists: nothing will change." : undefined,
      };
    },
    async run({ path: requested }) {
      const verdict = await guard.check(requested, true);
      if (!verdict.ok) return { ok: false, text: `Refused: ${verdict.reason}.` };
      if (verdict.outside) return { ok: false, text: "Refused: this tool works only inside the working folder." };

      const existed = await fs
        .stat(verdict.resolved)
        .then((s) => s.isDirectory())
        .catch(() => false);
      try {
        await fs.mkdir(verdict.resolved, { recursive: true });
      } catch {
        return { ok: false, text: "Could not create the folder." };
      }
      // Check again after the write, in case a link appeared in between.
      const after = await guard.check(verdict.resolved, true);
      if (!after.ok) return { ok: false, text: `Refused after creating: ${after.reason}.` };

      const name = shown(guard, verdict.resolved);
      return { ok: true, text: existed ? `Folder already exists: ${name}` : `Created folder: ${name}` };
    },
  });
}

export function listFolderTool(guard: PathGuard) {
  return defineTool({
    name: "list_folder",
    description: "List the files and folders directly inside a folder. The path is relative to the allowed folder.",
    input: z.object({
      path: z.string().max(1024).default(".").describe("Folder to list; '.' is the allowed folder itself"),
    }).strict(),
    writes: false,
    async run({ path: requested }) {
      const verdict = await guard.check(requested || ".");
      if (!verdict.ok) return { ok: false, text: `Refused: ${verdict.reason}.` };
      try {
        const all = await fs.readdir(verdict.resolved, { withFileTypes: true });
        // Protected names (.env, .git, keys ...) are not shown to the AI at all.
        const entries = all.filter((e) => !isProtectedName(e.name));
        const lines = entries
          .slice(0, 200)
          .map((e) => `${e.isDirectory() ? "[dir] " : "      "}${e.name}`);
        const more = entries.length > 200 ? `\n... and ${entries.length - 200} more` : "";
        return { ok: true, text: `${shown(guard, verdict.resolved)}:\n${lines.join("\n") || "(empty)"}${more}` };
      } catch {
        return { ok: false, text: "Could not list the folder." };
      }
    },
  });
}

export function outpostTools(guard: PathGuard): AgentTool[] {
  return [createFolderTool(guard), listFolderTool(guard)] as AgentTool[];
}
