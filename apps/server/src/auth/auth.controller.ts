import { Body, Controller, Get, HttpCode, HttpException, Inject, Post, Req, Res } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { WsServer } from "../ws/ws.server.js";
import { AuthService, SESSION_COOKIE } from "./auth.service.js";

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
  ) {}

  /** State-changing requests must come from our own page (on top of SameSite=Strict). */
  private requireOrigin(req: FastifyRequest) {
    const origin = req.headers.origin;
    if (!origin || !this.cfg.allowedOrigins.has(origin)) throw new HttpException("Origin not allowed.", 403);
  }

  @Post("login")
  @HttpCode(200)
  async login(@Req() req: FastifyRequest, @Res({ passthrough: true }) res: FastifyReply, @Body() body: unknown) {
    this.requireOrigin(req);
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
    return { user: result.session.user };
  }

  @Post("logout")
  @HttpCode(200)
  logout(@Req() req: FastifyRequest, @Res({ passthrough: true }) res: FastifyReply) {
    this.requireOrigin(req);
    const token = req.cookies[SESSION_COOKIE];
    const session = this.auth.validate(token);
    if (session) this.audit.record("logout", { user: session.user });
    if (token) this.ws.closeSession(token);
    this.auth.logout(token);
    res.clearCookie(SESSION_COOKIE, { path: "/" });
    return { ok: true };
  }

  @Get("me")
  me(@Req() req: FastifyRequest) {
    const session = this.auth.validate(req.cookies[SESSION_COOKIE]);
    if (!session) throw new HttpException("Not logged in.", 401);
    return { user: session.user };
  }
}
