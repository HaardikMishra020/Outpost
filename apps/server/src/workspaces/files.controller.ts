/**
 * The file browser: list a workspace's folders and read its text files from
 * the page. Read only. No AI call, nothing sent to the gateway.
 *
 * Same rules as the agent's tools: every path goes through the workspace's
 * PathGuard (no escapes, no links out, no protected names), protected names
 * are hidden from listings, and secrets in file text are redacted.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { Controller, Get, HttpException, Param, Query, Req } from "@nestjs/common";
import { isInside, isProtectedName, redactSecrets, type PathGuard } from "@outpost/agent";
import type { FileEntry } from "@outpost/shared";
import type { FastifyRequest } from "fastify";
import { AuditService } from "../audit/audit.service.js";
import { AuthService } from "../auth/auth.service.js";
import { requireSession } from "../auth/guards.js";
import { WorkspaceError, WorkspacesService } from "./workspaces.service.js";

export const MAX_LIST_ENTRIES = 1000;
export const MAX_VIEW_BYTES = 512 * 1024;

export type FileView =
  | { path: string; size: number; kind: "text"; text: string; redacted: number }
  | { path: string; size: number; kind: "binary" | "too_large" };

@Controller("api/workspaces")
export class FilesController {
  constructor(
    private readonly auth: AuthService,
    private readonly workspaces: WorkspacesService,
    private readonly audit: AuditService,
  ) {}

  private async open(req: FastifyRequest, rawId: string) {
    const session = requireSession(this.auth, req);
    const id = Number(rawId);
    if (!Number.isSafeInteger(id) || id < 1) throw new HttpException("Not found.", 404);
    try {
      return { session, ...(await this.workspaces.guard(id)) };
    } catch (err) {
      if (err instanceof WorkspaceError) throw new HttpException(err.message, err.status);
      throw err;
    }
  }

  @Get(":id/files")
  async list(@Req() req: FastifyRequest, @Param("id") rawId: string, @Query("path") rel = "") {
    const { guard } = await this.open(req, rawId);
    const dir = await resolve(guard, rel);
    const stat = await fs.stat(dir).catch(() => null);
    if (!stat?.isDirectory()) throw new HttpException("That folder does not exist.", 404);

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
    const truncated = entries.length > MAX_LIST_ENTRIES;
    return { path: shown(guard, dir), entries: entries.slice(0, MAX_LIST_ENTRIES), truncated, hidden };
  }

  @Get(":id/file")
  async read(@Req() req: FastifyRequest, @Param("id") rawId: string, @Query("path") rel = ""): Promise<FileView> {
    const { session, workspace, guard } = await this.open(req, rawId);
    if (!rel) throw new HttpException("Which file?", 400);
    const file = await resolve(guard, rel);
    const stat = await fs.stat(file).catch(() => null);
    if (!stat?.isFile()) throw new HttpException("That file does not exist.", 404);
    const where = shown(guard, file);
    this.audit.record("file_viewed", { user: session.user, workspace: workspace.name, path: where });

    if (stat.size > MAX_VIEW_BYTES) return { path: where, size: stat.size, kind: "too_large" };
    const buf = await fs.readFile(file);
    if (buf.subarray(0, 8192).includes(0)) return { path: where, size: stat.size, kind: "binary" };
    const { text, redacted } = redactSecrets(buf.toString("utf8"));
    return { path: where, size: stat.size, kind: "text", text, redacted };
  }
}

/** The guard's check, as an HTTP error. An empty path is the workspace itself. */
async function resolve(guard: PathGuard, rel: string): Promise<string> {
  if (typeof rel !== "string") throw new HttpException("Give one path.", 400);
  if (rel === "" || rel === ".") return guard.root;
  const r = await guard.check(rel);
  if (!r.ok) throw new HttpException(`Not allowed: ${r.reason}.`, 403);
  return r.resolved;
}

/** Workspace-relative, with forward slashes, for the page. */
function shown(guard: PathGuard, resolved: string): string {
  return path.relative(guard.root, resolved).split(path.sep).join("/");
}
