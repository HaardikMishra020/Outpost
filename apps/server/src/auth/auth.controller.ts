import { Body, Controller, Get, HttpCode, HttpException, Inject, Post, Req, Res } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { WsServer } from "../ws/ws.server.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { AuthService, SESSION_COOKIE } from "./auth.service.js";
import { requireSession } from "./guards.js";

const LoginBody = z.object({
  username: z.string().min(1).max(100),
  password: z.string().min(1).max(200),
});

@Controller("api")
export class AuthController {
  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly ws: WsServer,
    private readonly conversations: ConversationsService,
  ) {}

  @Post("login")
  @HttpCode(200)
  async login(@Req() req: FastifyRequest, @Res({ passthrough: true }) res: FastifyReply, @Body() body: unknown) {
    const parsed = LoginBody.safeParse(body);
    if (!parsed.success) throw new HttpException("Username and password are required.", 400);

    const result = await this.auth.login(parsed.data.username, parsed.data.password, req.ip);
    if ("error" in result) {
      this.audit.record("login_failed", { username: parsed.data.username, ip: req.ip, status: result.status });
      throw new HttpException(result.error, result.status);
    }
    this.audit.record("login", { user: result.session.user, ip: req.ip });
    res.setCookie(SESSION_COOKIE, result.session.token, {
      httpOnly: true,
      sameSite: "strict",
      secure: this.cfg.cookieSecure,
      path: "/",
      maxAge: this.cfg.sessionHours * 3600,
    });
    return { user: result.session.user, role: result.session.role };
  }

  @Post("logout")
  @HttpCode(200)
  logout(@Req() req: FastifyRequest, @Res({ passthrough: true }) res: FastifyReply) {
    const token = req.cookies[SESSION_COOKIE];
    const session = this.auth.validate(token);
    if (session) this.audit.record("logout", { user: session.user });
    if (token) this.ws.closeSession(token);
    this.auth.logout(token);
    // Logging out of the last session stops anything still running for that user.
    if (session && this.auth.sessionsOf(session.userId).length === 0) this.conversations.stopAllOf(session.userId);
    res.clearCookie(SESSION_COOKIE, { path: "/" });
    return { ok: true };
  }

  @Get("me")
  me(@Req() req: FastifyRequest) {
    const session = requireSession(this.auth, req);
    return { user: session.user, role: session.role };
  }
}
