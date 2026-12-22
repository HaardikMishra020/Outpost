/**
 * Rename, delete and export saved conversations. The list itself and opening
 * one go over the WebSocket. Every route checks that the conversation is the
 * signed-in user's own; anyone else's answers 404, as if it did not exist.
 */
import { Body, Controller, Delete, Get, HttpCode, HttpException, Param, Patch, Req, Res } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { AuditService } from "../audit/audit.service.js";
import { AuthService } from "../auth/auth.service.js";
import { requireSession } from "../auth/guards.js";
import { ConversationsService } from "./conversations.service.js";

const Id = z.string().uuid();
const RenameBody = z.object({ title: z.string().trim().min(1).max(100) });

@Controller("api/conversations")
export class ConversationsController {
  constructor(
    private readonly auth: AuthService,
    private readonly conversations: ConversationsService,
    private readonly audit: AuditService,
  ) {}

  private id(raw: string) {
    const r = Id.safeParse(raw);
    if (!r.success) throw new HttpException("Not found.", 404);
    return r.data;
  }

  @Patch(":id")
  @HttpCode(200)
  rename(@Req() req: FastifyRequest, @Param("id") raw: string, @Body() body: unknown) {
    const session = requireSession(this.auth, req);
    const parsed = RenameBody.safeParse(body);
    if (!parsed.success) throw new HttpException("A title of 1 to 100 characters is required.", 400);
    if (!this.conversations.rename(this.id(raw), session.userId, parsed.data.title)) throw new HttpException("Not found.", 404);
    return { ok: true };
  }

  @Delete(":id")
  @HttpCode(200)
  remove(@Req() req: FastifyRequest, @Param("id") raw: string) {
    const session = requireSession(this.auth, req);
    const id = this.id(raw);
    if (!this.conversations.delete(id, session.userId)) throw new HttpException("Not found.", 404);
    this.audit.record("conversation_deleted", { user: session.user, conversation: id });
    return { ok: true };
  }

  @Get(":id/export")
  export(@Req() req: FastifyRequest, @Res({ passthrough: true }) res: FastifyReply, @Param("id") raw: string) {
    const session = requireSession(this.auth, req);
    const out = this.conversations.exportMarkdown(this.id(raw), session.userId);
    if (!out) throw new HttpException("Not found.", 404);
    const file = out.title.replace(/[^\p{L}\p{N} ._-]+/gu, "").trim().slice(0, 60) || "conversation";
    res.header("content-type", "text/markdown; charset=utf-8");
    res.header("content-disposition", `attachment; filename="${file.replace(/"/g, "")}.md"; filename*=UTF-8''${encodeURIComponent(file)}.md`);
    res.header("cache-control", "no-store");
    return out.markdown;
  }
}
