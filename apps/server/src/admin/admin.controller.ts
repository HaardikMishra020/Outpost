/**
 * The admin area: users and roles, which models users may pick, and how long
 * conversations are kept. Only inside the limits set in the server config;
 * nothing here can add programs, folders or widen a limit.
 *
 * Every change needs the admin's password again (confirmPassword) and is
 * audited with the values before and after.
 */
import { Body, Controller, Get, HttpCode, HttpException, Param, Patch, Post, Put, Req } from "@nestjs/common";
import { MODEL_NAMES } from "@outpost/shared";
import type { FastifyRequest } from "fastify";
import { z } from "zod";
import { GatewayStatusService } from "../agent/gateway-status.service.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService, type Session } from "../auth/auth.service.js";
import { requireAdmin } from "../auth/guards.js";
import { hashPassword } from "../auth/password.js";
import { Store } from "../db/store.js";
import { USERNAME_RE, type User } from "../db/users.js";
import { WsServer } from "../ws/ws.server.js";

const Confirm = { confirmPassword: z.string().min(1).max(200) };
const Role = z.enum(["admin", "user"]);
const NewPassword = z.string().min(12, "Passwords need at least 12 characters.").max(200);

const CreateUser = z.object({
  ...Confirm,
  username: z.string().regex(USERNAME_RE, "Usernames are 2-40 letters, digits, dots, dashes or underscores."),
  password: NewPassword,
  role: Role,
});
const UpdateUser = z.object({
  ...Confirm,
  role: Role.optional(),
  disabled: z.boolean().optional(),
  password: NewPassword.optional(),
});
const UpdateSettings = z.object({
  ...Confirm,
  allowedModels: z.array(z.enum(MODEL_NAMES)).min(1, "Allow at least one model."),
  defaultModel: z.enum(MODEL_NAMES),
  retentionDays: z.number().int(),
});

const publicUser = (u: User) => ({ id: u.id, username: u.username, role: u.role, disabled: u.disabled, createdAt: u.createdAt });

@Controller("api/admin")
export class AdminController {
  constructor(
    private readonly auth: AuthService,
    private readonly store: Store,
    private readonly audit: AuditService,
    private readonly ws: WsServer,
    private readonly conversations: ConversationsService,
    private readonly gatewayStatus: GatewayStatusService,
  ) {}

  /** Admin role, a valid body, and the admin's password typed again. */
  private async authorize<T extends { confirmPassword: string }>(req: FastifyRequest, schema: z.ZodType<T>, body: unknown) {
    const session = requireAdmin(this.auth, req);
    const parsed = schema.safeParse(body);
    if (!parsed.success) throw new HttpException(parsed.error.issues[0]?.message ?? "Invalid request.", 400);
    if (!(await this.auth.confirmPassword(session, parsed.data.confirmPassword, req.ip))) {
      this.audit.record("admin_confirm_failed", { user: session.user, ip: req.ip, path: req.url });
      throw new HttpException("Your password was not right. Nothing was changed.", 403);
    }
    return { session, data: parsed.data };
  }

  @Get("users")
  users(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    return this.store.users.list().map(publicUser);
  }

  @Post("users")
  @HttpCode(201)
  async createUser(@Req() req: FastifyRequest, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, CreateUser, body);
    if (this.store.users.credentials(data.username)) throw new HttpException("That username is taken.", 409);
    const user = this.store.users.create(data.username, await hashPassword(data.password), data.role);
    this.audit.record("admin_user_created", { user: session.user, target: user.username, role: user.role });
    return publicUser(user);
  }

  @Patch("users/:id")
  async updateUser(@Req() req: FastifyRequest, @Param("id") rawId: string, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, UpdateUser, body);
    const id = Number(rawId);
    const before = Number.isInteger(id) ? this.store.users.byId(id) : null;
    if (!before) throw new HttpException("No such user.", 404);

    const losesAdmin = before.role === "admin" && !before.disabled && (data.role === "user" || data.disabled === true);
    if (losesAdmin && this.store.users.activeAdmins() <= 1) {
      throw new HttpException("This is the last active admin. Make another user admin first.", 409);
    }

    const after = this.store.users.update(id, {
      role: data.role,
      disabled: data.disabled,
      passwordHash: data.password ? await hashPassword(data.password) : undefined,
    })!;
    this.audit.record("admin_user_updated", {
      user: session.user,
      target: before.username,
      before: { role: before.role, disabled: before.disabled },
      after: { role: after.role, disabled: after.disabled },
      passwordChanged: !!data.password,
    });

    // Disabled or new password: end their sessions (keep the admin's own current one).
    if (data.disabled === true || data.password) this.endSessions(after.id, session);
    if (data.disabled === true) this.conversations.stopAllOf(after.id);
    return publicUser(after);
  }

  @Get("settings")
  settings(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    return this.settingsView();
  }

  @Put("settings")
  async updateSettings(@Req() req: FastifyRequest, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, UpdateSettings, body);
    const before = this.store.settings.get();
    try {
      const after = this.store.settings.set({ allowedModels: data.allowedModels, defaultModel: data.defaultModel, retentionDays: data.retentionDays });
      this.audit.record("admin_settings_updated", { user: session.user, before, after });
    } catch (err) {
      throw new HttpException(err instanceof Error ? err.message : "Invalid settings.", 400);
    }
    // A shorter retention applies straight away.
    if (data.retentionDays < before.retentionDays) this.conversations.cleanup();
    return this.settingsView();
  }

  private settingsView() {
    const s = this.store.settings.get();
    return {
      models: { known: [...MODEL_NAMES], keyAllows: this.gatewayStatus.keyModels, allowed: s.allowedModels, default: s.defaultModel },
      retentionDays: s.retentionDays,
      maxRetentionDays: this.store.settings.limits.maxRetentionDays,
    };
  }

  private endSessions(userId: number, admin: Session) {
    for (const token of this.auth.endSessionsOf(userId, admin.token)) this.ws.closeSession(token);
  }
}
