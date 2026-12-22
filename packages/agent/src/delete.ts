/**
 * The delete tool. Only offered where the change can be undone (the server
 * decides), and only for what a snapshot fully covers: so it refuses links,
 * protected names (.env, .git, keys: snapshots never copy them), file types
 * the agent may not change, and folders with too many files.
 *
 * Everything is checked twice: for the approval card, and again just before
 * deleting, in case something changed in between.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { isProtectedName, type PathGuard } from "./guard.js";
import { extensionAllowed } from "./mcp/filesystem.js";
import { cap, redactSecrets } from "./mcp/sanitize.js";
import { defineTool } from "./tools.js";

export type DeleteLimits = {
  /** File types the agent may change; every file deleted must be one of them. */
  writeExtensions: string[];
  /** Most files one delete may remove. */
  maxFiles: number;
};

export const DEFAULT_DELETE_MAX_FILES = 200;

type Inspected =
  | { ok: false; reason: string }
  | { ok: true; resolved: string; shown: string; kind: "file" | "folder"; files: string[]; folders: number };

const toShown = (root: string, abs: string) => path.relative(root, abs).split(path.sep).join("/");

/** Everything a delete of `requested` would remove, or why it may not. */
export async function inspectDelete(guard: PathGuard, requested: string, limits: DeleteLimits): Promise<Inspected> {
  const verdict = await guard.check(requested, true);
  if (!verdict.ok) return { ok: false, reason: verdict.reason };
  // Deleting is for the working folder, where it can be undone. Elsewhere, the shell (which asks) does it.
  if (verdict.outside) return { ok: false, reason: "delete_path works only inside the working folder, where it can be undone" };
  const resolved = verdict.resolved;
  if (resolved === guard.root) return { ok: false, reason: "the workspace folder itself cannot be deleted" };
  const shown = toShown(guard.root, resolved);

  const stat = await fs.lstat(resolved).catch(() => null);
  if (!stat) return { ok: false, reason: `${shown} does not exist` };
  if (stat.isSymbolicLink()) return { ok: false, reason: `${shown} is a link; links are not deleted` };

  const typeOk = (file: string) => extensionAllowed(limits.writeExtensions, file);

  if (stat.isFile()) {
    if (!typeOk(resolved)) {
      return { ok: false, reason: `file type ".${path.extname(resolved).slice(1) || "(none)"}" may not be changed; allowed: ${limits.writeExtensions.join(", ")}` };
    }
    return { ok: true, resolved, shown, kind: "file", files: [shown], folders: 0 };
  }
  if (!stat.isDirectory()) return { ok: false, reason: `${shown} is not a file or folder` };

  const files: string[] = [];
  let folders = 1;
  const walk = async (dir: string): Promise<string | null> => {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      const rel = toShown(guard.root, full);
      if (isProtectedName(e.name)) return `${rel} is protected, so this folder can't be deleted`;
      if (e.isSymbolicLink()) return `${rel} is a link, so this folder can't be deleted`;
      if (e.isDirectory()) {
        folders++;
        const bad = await walk(full);
        if (bad) return bad;
      } else if (e.isFile()) {
        if (!typeOk(full)) return `${rel} is a type the agent may not change, so this folder can't be deleted`;
        files.push(rel);
        if (files.length > limits.maxFiles) return `the folder has more than ${limits.maxFiles} files; delete smaller parts`;
      } else {
        return `${rel} is not a regular file, so this folder can't be deleted`;
      }
    }
    return null;
  };
  const bad = await walk(resolved).catch((err: NodeJS.ErrnoException) => `the folder could not be read (${err.code ?? "error"})`);
  if (bad) return { ok: false, reason: bad };
  return { ok: true, resolved, shown, kind: "folder", files, folders };
}

export function deleteTool(guard: PathGuard, limits: DeleteLimits) {
  return defineTool({
    name: "delete_path",
    description:
      "Delete one file, or one folder with everything in it. The path is relative to the allowed folder. The user approves it first and can undo it.",
    input: z
      .object({
        path: z.string().min(1).max(1024).describe("File or folder to delete, e.g. notes/old.md or drafts"),
      })
      .strict(),
    writes: true,
    async preview({ path: requested }) {
      const i = await inspectDelete(guard, requested, limits);
      if (!i.ok) return i;
      if (i.kind === "file") {
        const text = await fs.readFile(i.resolved, "utf8").catch(() => "");
        return { ok: true, action: "Delete file", target: i.shown, detail: cap(redactSecrets(text).text, 4000) || undefined };
      }
      const n = i.files.length;
      const sub = i.folders - 1;
      return {
        ok: true,
        action: "Delete folder",
        target: i.shown,
        warning: `Deletes ${n} file${n === 1 ? "" : "s"}${sub ? ` and ${sub} folder${sub === 1 ? "" : "s"}` : ""} inside it.`,
        detail: n ? i.files.slice(0, 50).join("\n") + (n > 50 ? `\n... and ${n - 50} more` : "") : undefined,
      };
    },
    async run({ path: requested }) {
      // Check again: the folder may have changed while the approval was open.
      const i = await inspectDelete(guard, requested, limits);
      if (!i.ok) return { ok: false, text: `Refused: ${i.reason}.` };
      try {
        await fs.rm(i.resolved, { recursive: i.kind === "folder" });
      } catch {
        return { ok: false, text: `Could not delete ${i.shown}.` };
      }
      return {
        ok: true,
        text: i.kind === "file" ? `Deleted file: ${i.shown}` : `Deleted folder: ${i.shown} (${i.files.length} files)`,
      };
    },
  });
}
