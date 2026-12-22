/**
 * Passkeys for approvals, and turning on Auto. The gateway only passes these
 * on: the agent keeps the passkeys it trusts, checks every signature, and
 * adds a passkey only with a one-time code made on the server itself.
 */
import { Body, Controller, Delete, Get, HttpCode, HttpException, Param, Post, Req } from "@nestjs/common";
import { PasskeyAssertion, PasskeyRegistration } from "@outpost/shared";
import type { FastifyRequest } from "fastify";
import { z } from "zod";
import { AgentError, AgentLinkService } from "../agent/agent-link.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService } from "../auth/auth.service.js";
import { requireSession } from "../auth/guards.js";
import { WorkspacesService } from "../workspaces/workspaces.service.js";

const Minutes = z.union([z.literal(15), z.literal(30), z.literal(60)]);
const AutoChallenge = z.object({ workspace: z.number().int().positive(), minutes: Minutes });
const AutoGrant = AutoChallenge.extend({ challenge: z.string().max(100), assertion: PasskeyAssertion });

@Controller("api")
export class PasskeysController {
  constructor(
    private readonly auth: AuthService,
    private readonly link: AgentLinkService,
    private readonly audit: AuditService,
    private readonly workspaces: WorkspacesService,
  ) {}

  private async ask<T>(method: Parameters<AgentLinkService["request"]>[0], params: unknown): Promise<T> {
    try {
      return await this.link.request<T>(method, params);
    } catch (err) {
      if (err instanceof AgentError) throw new HttpException(err.message, err.status);
      throw err;
    }
  }

  private parse<T>(schema: z.ZodType<T>, body: unknown): T {
    const r = schema.safeParse(body);
    if (!r.success) throw new HttpException(r.error.issues[0]?.message ?? "Invalid request.", 400);
    return r.data;
  }

  /** Whether approvals need a passkey on this server, and yours there. */
  @Get("passkeys")
  list(@Req() req: FastifyRequest) {
    const session = requireSession(this.auth, req);
    return this.ask("passkeys_list", { user: session.user });
  }

  @Post("passkeys")
  @HttpCode(201)
  async add(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = requireSession(this.auth, req);
    const passkey = this.parse(PasskeyRegistration, body);
    try {
      const added = await this.ask<{ id: string; name: string }>("passkey_add", { user: session.user, passkey });
      this.audit.record("passkey_added", { user: session.user, ip: req.ip, name: added.name });
      return added;
    } catch (err) {
      this.audit.record("passkey_refused", { user: session.user, ip: req.ip, reason: (err as Error).message });
      throw err;
    }
  }

  @Delete("passkeys/:id")
  async remove(@Req() req: FastifyRequest, @Param("id") id: string) {
    const session = requireSession(this.auth, req);
    if (id.length > 1_400) throw new HttpException("No such passkey.", 404);
    await this.ask("passkey_remove", { user: session.user, id });
    this.audit.record("passkey_removed", { user: session.user, ip: req.ip });
    return { ok: true };
  }

  /** What your passkey must sign to turn on Auto in a workspace (required: false when the server needs none). */
  @Post("auto/challenge")
  @HttpCode(200)
  challenge(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = requireSession(this.auth, req);
    const p = this.parse(AutoChallenge, body);
    this.autoAllowed(p.workspace);
    return this.ask("auto_challenge", { user: session.user, workspaceId: p.workspace, minutes: p.minutes });
  }

  @Post("auto/grant")
  @HttpCode(200)
  async grant(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = requireSession(this.auth, req);
    const p = this.parse(AutoGrant, body);
    this.autoAllowed(p.workspace);
    const r = await this.ask<{ until: string }>("auto_grant", {
      user: session.user,
      workspaceId: p.workspace,
      minutes: p.minutes,
      challenge: p.challenge,
      assertion: p.assertion,
    });
    this.audit.record("auto_granted", { user: session.user, workspace: p.workspace, minutes: p.minutes, until: r.until });
    return r;
  }

  private autoAllowed(id: number) {
    const w = this.workspaces.byId(id);
    if (!w || w.archived) throw new HttpException("No such workspace.", 404);
    if (w.maxMode !== "auto") throw new HttpException("This workspace doesn't allow Auto.", 403);
  }
}
