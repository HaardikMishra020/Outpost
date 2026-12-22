import { Body, Controller, Get, HttpCode, HttpException, Inject, Post, Req, Res } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { WsServer } from "../ws/ws.server.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { AuthService, CONFIRM_ERRORS, SESSION_COOKIE, type Session } from "./auth.service.js";
import { requireSession } from "./guards.js";

const LoginBody = z.object({
  username: z.string().min(1).max(100),
  password: z.string().min(1).max(200),
  /** Authenticator code or recovery code, once the server asked for it. */
  code: z.string().max(40).optional(),
});
const ConfirmBody = z.object({ confirmPassword: z.string().min(1).max(200), confirmCode: z.string().max(40).optional() });
const CodeBody = z.object({ code: z.string().min(1).max(40) });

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

    const result = await this.auth.login(parsed.data.username, parsed.data.password, req.ip, parsed.data.code);
    if ("codeRequired" in result) return { codeRequired: true };
    if ("error" in result) {
      this.audit.record("login_failed", { username: parsed.data.username, ip: req.ip, status: result.status, code: parsed.data.code ? "wrong" : undefined });
      throw new HttpException(result.error, result.status);
    }
    this.audit.record("login", { user: result.session.user, ip: req.ip, twoFactor: result.factor });
    if (result.factor === "recovery") this.audit.record("recovery_code_used", { user: result.session.user, ip: req.ip });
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
    const session = this.auth.validate(token, true);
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
    const session = requireSession(this.auth, req, true);
    return {
      user: session.user,
      role: session.role,
      twoFactor: this.isOn(session),
      recoveryCodesLeft: this.auth.recoveryCodesLeft(session.userId),
      // 2FA is required on this server and this account hasn't set it up: nothing else works yet.
      twoFactorRequired: this.auth.mustSetUpTwoFactor(session),
      /** Every account here must use 2FA, so it can't be turned off. */
      twoFactorMandatory: this.auth.twoFactorRequired,
    };
  }

  // ---------- your own two-factor sign-in ----------

  /** Start: needs the password. Returns the secret for the authenticator app; nothing is saved yet. */
  @Post("account/two-factor/start")
  @HttpCode(200)
  async startTwoFactor(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = await this.confirmed(req, body, true);
    if (this.isOn(session)) throw new HttpException("Two-factor sign-in is already on.", 409);
    return this.auth.startTwoFactor(session);
  }

  /** Finish: the first code from the app turns it on. Returns the recovery codes, shown once. */
  @Post("account/two-factor/finish")
  @HttpCode(200)
  finishTwoFactor(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = requireSession(this.auth, req, true);
    const parsed = CodeBody.safeParse(body);
    if (!parsed.success) throw new HttpException("Enter the 6-digit code from the app.", 400);
    if (this.isOn(session)) throw new HttpException("Two-factor sign-in is already on.", 409);
    const codes = this.auth.finishTwoFactor(session, parsed.data.code, req.ip);
    if (!codes) throw new HttpException("That code is not right, or the setup expired. Check the app's clock, or start again.", 400);
    this.audit.record("two_factor_enabled", { user: session.user, ip: req.ip });
    this.endOtherSessions(session); // they were signed in without the code
    return { recoveryCodes: codes };
  }

  @Post("account/two-factor/recovery-codes")
  @HttpCode(200)
  async renewRecoveryCodes(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = await this.confirmed(req, body);
    const codes = this.auth.renewRecoveryCodes(session.userId);
    if (!codes) throw new HttpException("Two-factor sign-in is off.", 409);
    this.audit.record("recovery_codes_renewed", { user: session.user, ip: req.ip });
    return { recoveryCodes: codes };
  }

  @Post("account/two-factor/disable")
  @HttpCode(200)
  async disableTwoFactor(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = await this.confirmed(req, body);
    if (!this.isOn(session)) throw new HttpException("Two-factor sign-in is already off.", 409);
    if (this.auth.twoFactorRequired) throw new HttpException("This server requires two-factor sign-in, so it can't be turned off. Renew the recovery codes instead, or ask an admin to reset it.", 403);
    this.auth.disableTwoFactor(session.userId);
    this.audit.record("two_factor_disabled", { user: session.user, ip: req.ip, by: session.user });
    return { ok: true };
  }

  private isOn(session: Session) {
    return this.auth.hasTwoFactor(session.userId);
  }

  /** The signed-in user, after their password (and code, if 2FA is on) again. */
  private async confirmed(req: FastifyRequest, body: unknown, allowSetup = false): Promise<Session> {
    const session = requireSession(this.auth, req, allowSetup);
    const parsed = ConfirmBody.safeParse(body);
    if (!parsed.success) throw new HttpException("Your password is needed to confirm.", 400);
    const check = await this.auth.confirm(session, parsed.data.confirmPassword, parsed.data.confirmCode, req.ip);
    if (!check.ok) {
      this.audit.record("account_confirm_failed", { user: session.user, ip: req.ip, path: req.url, reason: check.reason });
      throw new HttpException(CONFIRM_ERRORS[check.reason], check.reason === "limited" ? 429 : 403);
    }
    if (check.factor === "recovery") this.audit.record("recovery_code_used", { user: session.user, ip: req.ip });
    return session;
  }

  private endOtherSessions(session: Session) {
    for (const token of this.auth.endSessionsOf(session.userId, session.token)) this.ws.closeSession(token);
  }
}
