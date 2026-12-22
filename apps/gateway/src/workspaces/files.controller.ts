/**
 * The file browser: list a workspace's folders and read its text files from
 * the page. Read only. No AI call.
 *
 * The gateway has no files: it asks the server's agent, which applies the
 * same rules as its tools (the workspace's PathGuard, protected names hidden,
 * secrets redacted). The gateway checks who asks and records it.
 */
import { Controller, Get, HttpException, Param, Query, Req } from "@nestjs/common";
import type { FastifyRequest } from "fastify";
import { AgentError, AgentLinkService } from "../agent/agent-link.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService } from "../auth/auth.service.js";
import { requireSession } from "../auth/guards.js";
import { WorkspacesService } from "./workspaces.service.js";

@Controller("api/workspaces")
export class FilesController {
  constructor(
    private readonly auth: AuthService,
    private readonly workspaces: WorkspacesService,
    private readonly link: AgentLinkService,
    private readonly audit: AuditService,
  ) {}

  private open(req: FastifyRequest, rawId: string, rel: unknown) {
    const session = requireSession(this.auth, req);
    const id = Number(rawId);
    if (!Number.isSafeInteger(id) || id < 1) throw new HttpException("Not found.", 404);
    const workspace = this.workspaces.byId(id);
    if (!workspace) throw new HttpException("No such workspace.", 404);
    if (workspace.archived) throw new HttpException("This workspace can't be used: archived.", 409);
    if (typeof rel !== "string" || rel.length > 4096) throw new HttpException("Give one path.", 400);
    return { session, workspace };
  }

  private async ask<T>(method: "files_list" | "files_read", workspaceId: number, path: string): Promise<T> {
    try {
      return await this.link.request<T>(method, { workspaceId, path });
    } catch (err) {
      if (err instanceof AgentError) throw new HttpException(err.message, err.status);
      throw err;
    }
  }

  @Get(":id/files")
  async list(@Req() req: FastifyRequest, @Param("id") rawId: string, @Query("path") rel = "") {
    const { workspace } = this.open(req, rawId, rel);
    return this.ask("files_list", workspace.id, rel);
  }

  @Get(":id/file")
  async read(@Req() req: FastifyRequest, @Param("id") rawId: string, @Query("path") rel = "") {
    const { session, workspace } = this.open(req, rawId, rel);
    if (!rel) throw new HttpException("Which file?", 400);
    const view = await this.ask<{ path: string }>("files_read", workspace.id, rel);
    this.audit.record("file_viewed", { user: session.user, workspace: workspace.name, path: view.path });
    return view;
  }
}
