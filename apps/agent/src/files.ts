/**
 * The file browser's reads, done here on the server for the gateway: list a
 * workspace's folders and read its text files. Read only.
 *
 * Same rules as the agent's tools: every path goes through the workspace's
 * PathGuard (no escapes, no links out, no protected names), protected names
 * are hidden from listings, and secrets in file text are redacted.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { isInside, isProtectedName, redactSecrets, type PathGuard } from "@outpost/agent";
import type { FileEntry } from "@outpost/shared";
import { WorkspaceError } from "./workspaces.service.js";

export const MAX_LIST_ENTRIES = 1000;
export const MAX_VIEW_BYTES = 512 * 1024;

export type FileList = { path: string; entries: FileEntry[]; truncated: boolean; hidden: number };
export type FileView =
  | { path: string; size: number; kind: "text"; text: string; redacted: number }
  | { path: string; size: number; kind: "binary" | "too_large" };

export async function listFiles(guard: PathGuard, rel: string): Promise<FileList> {
  const dir = await resolve(guard, rel);
  const stat = await fs.stat(dir).catch(() => null);
  if (!stat?.isDirectory()) throw new WorkspaceError("That folder does not exist.", 404);

  const dirents = await fs.readdir(dir, { withFileTypes: true });
  const entries: FileEntry[] = [];
  let hidden = 0;
  for (const d of dirents) {
    if (isProtectedName(d.name)) {
      hidden++;
      continue;
    }
    const full = path.join(dir, d.name);
    // A link counts only if it stays inside the workspace.
    const real = d.isSymbolicLink() ? await fs.realpath(full).catch(() => null) : full;
    if (!real || !isInside(guard.root, real)) {
      hidden++;
      continue;
    }
    const s = await fs.stat(real).catch(() => null);
    if (!s || (!s.isFile() && !s.isDirectory())) continue;
    entries.push({
      name: d.name,
      type: s.isDirectory() ? "dir" : "file",
      size: s.isFile() ? s.size : null,
      modified: s.mtime.toISOString(),
    });
  }
  entries.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === "dir" ? -1 : 1));
  return { path: shown(guard, dir), entries: entries.slice(0, MAX_LIST_ENTRIES), truncated: entries.length > MAX_LIST_ENTRIES, hidden };
}

export async function readFile(guard: PathGuard, rel: string): Promise<FileView> {
  if (!rel) throw new WorkspaceError("Which file?");
  const file = await resolve(guard, rel);
  const stat = await fs.stat(file).catch(() => null);
  if (!stat?.isFile()) throw new WorkspaceError("That file does not exist.", 404);
  const where = shown(guard, file);
  if (stat.size > MAX_VIEW_BYTES) return { path: where, size: stat.size, kind: "too_large" };
  const buf = await fs.readFile(file);
  if (buf.subarray(0, 8192).includes(0)) return { path: where, size: stat.size, kind: "binary" };
  const { text, redacted } = redactSecrets(buf.toString("utf8"));
  return { path: where, size: stat.size, kind: "text", text, redacted };
}

/** The guard's check. An empty path is the workspace itself. */
async function resolve(guard: PathGuard, rel: string): Promise<string> {
  if (typeof rel !== "string") throw new WorkspaceError("Give one path.");
  if (rel === "" || rel === ".") return guard.root;
  const r = await guard.check(rel);
  if (!r.ok) throw new WorkspaceError(`Not allowed: ${r.reason}.`, 403);
  return r.resolved;
}

/** Workspace-relative, with forward slashes, for the page. */
function shown(guard: PathGuard, resolved: string): string {
  return path.relative(guard.root, resolved).split(path.sep).join("/");
}
