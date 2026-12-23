/**
 * The admin area: users and roles, workspaces, which models users may pick,
 * and how long conversations are kept. Only inside the limits set in the server
 * config: workspaces only inside the workspace roots, file types only from the
 * server's list. Nothing here can add programs or widen a limit.
 *
 * Every change needs the admin's password again (confirmPassword), and their
 * authenticator code too if they have 2FA on (confirmCode), and is audited
 * with the values before and after.
 */
import { Body, Controller, Get, HttpCode, HttpException, Inject, Param, Patch, Post, Put, Req } from "@nestjs/common";
import { CONFIG, type ServerConfig } from "../config.js";
import { MAX_MODES, MODEL_NAMES, PasskeyAssertion } from "@outpost/shared";
import type { FastifyRequest } from "fastify";
import { z } from "zod";
import { AgentError, AgentLinkService } from "../agent/agent-link.service.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService, CONFIRM_ERRORS, type Session } from "../auth/auth.service.js";
import { requireAdmin } from "../auth/guards.js";
import { hashPassword } from "../auth/password.js";
import { Store } from "../db/store.js";
import { USERNAME_RE, type User } from "../db/users.js";
import type { Workspace } from "../db/workspaces.js";
import { WorkspaceError, WorkspacesService } from "../workspaces/workspaces.service.js";
import { WsServer } from "../ws/ws.server.js";
import { BundlesService } from "../install/bundles.service.js";

const Confirm = { confirmPassword: z.string().min(1).max(200), confirmCode: z.string().max(40).optional() };
const Role = z.enum(["admin", "user"]);
const NewPassword = z.string().min(12, "Passwords need at least 12 characters.").max(200);

const NewAgent = z.object({ name: z.string().trim().min(1).max(60), ...Confirm });
const RevokeAgent = z.object({ ...Confirm });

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
  /** Turn off the user's 2FA (lost phone and recovery codes). They can set it up again. */
  resetTwoFactor: z.literal(true).optional(),
});
const UpdateSettings = z.object({
  ...Confirm,
  allowedModels: z.array(z.enum(MODEL_NAMES)).min(1, "Allow at least one model."),
  defaultModel: z.enum(MODEL_NAMES),
  retentionDays: z.number().int(),
});

// Broad access (step 8): the admins' allow / ask / deny rules, kept on the agent.
const RuleChange = z.union([
  z.object({ op: z.literal("add"), rule: z.object({ effect: z.enum(["allow", "ask", "deny"]), kind: z.enum(["write", "read", "command", "host"]), pattern: z.string().max(300) }) }),
  z.object({ op: z.literal("remove"), id: z.string().max(64) }),
]);
const RulesChallenge = z.object({ change: RuleChange });
const RulesApply = z.object({ ...Confirm, change: RuleChange, challenge: z.string().max(100).optional(), assertion: PasskeyAssertion.optional() });

const Mode = z.enum(["read", "write"]);
const Extensions = z.array(z.string().max(16)).max(50).nullable();
const McpServers = z.array(z.string().max(40)).max(20);
const MaxModeField = z.enum(MAX_MODES);
const CommandHosts = z.array(z.string().max(253)).max(20);
const TaskLimitsField = z
  .object({ steps: z.number().int().positive(), tokens: z.number().int().positive(), minutes: z.number().int().positive() })
  .nullable();
const CreateWorkspace = z.object({
  ...Confirm,
  name: z.string().max(100),
  path: z.string().min(1, "Give the full path of the folder.").max(1024),
  mode: Mode,
  writeExtensions: Extensions,
  mcpServers: McpServers.optional(),
  maxMode: MaxModeField.optional(),
  commands: z.boolean().optional(),
  commandHosts: CommandHosts.optional(),
  taskLimits: TaskLimitsField.optional(),
});
const UpdateWorkspace = z.object({
  ...Confirm,
  name: z.string().max(100).optional(),
  mode: Mode.optional(),
  writeExtensions: Extensions.optional(),
  mcpServers: McpServers.optional(),
  maxMode: MaxModeField.optional(),
  commands: z.boolean().optional(),
  commandHosts: CommandHosts.optional(),
  taskLimits: TaskLimitsField.optional(),
  archived: z.boolean().optional(),
});

const workspaceAudit = (w: Workspace) => ({
  name: w.name,
  path: w.path,
  mode: w.mode,
  writeExtensions: w.writeExtensions,
  mcpServers: w.mcpServers,
  maxMode: w.maxMode,
  commands: w.commands,
  commandHosts: w.commandHosts,
  taskLimits: w.taskLimits,
  archived: w.archived,
});

const publicUser = (u: User) => ({ id: u.id, username: u.username, role: u.role, disabled: u.disabled, twoFactor: u.twoFactor, createdAt: u.createdAt });

@Controller("api/admin")
export class AdminController {
  constructor(
    private readonly auth: AuthService,
    private readonly store: Store,
    private readonly audit: AuditService,
    private readonly ws: WsServer,
    private readonly conversations: ConversationsService,
    private readonly link: AgentLinkService,
    private readonly workspaces: WorkspacesService,
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly bundles: BundlesService,
  ) {}

  /** Admin role, a valid body, and the admin's password typed again. */
  private async authorize<T extends { confirmPassword: string; confirmCode?: string }>(req: FastifyRequest, schema: z.ZodType<T>, body: unknown) {
    const session = requireAdmin(this.auth, req);
    const parsed = schema.safeParse(body);
    if (!parsed.success) throw new HttpException(parsed.error.issues[0]?.message ?? "Invalid request.", 400);
    const check = await this.auth.confirm(session, parsed.data.confirmPassword, parsed.data.confirmCode, req.ip);
    if (!check.ok) {
      this.audit.record("admin_confirm_failed", { user: session.user, ip: req.ip, path: req.url, reason: check.reason });
      throw new HttpException(CONFIRM_ERRORS[check.reason], check.reason === "limited" ? 429 : 403);
    }
    if (check.factor === "recovery") this.audit.record("recovery_code_used", { user: session.user, ip: req.ip });
    return { session, data: parsed.data };
  }

  /** Servers whose agent may connect: enrolled, waiting for their code, or revoked. */
  @Get("agents")
  agents(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    const m = this.bundles.manifest();
    return {
      items: this.link.agents(),
      url: this.cfg.agentUrl,
      // The one-line install: which agent version this gateway hands out, for which CPUs.
      install: m ? { version: m.version, arches: Object.keys(m.bundles).filter((k) => m.bundles[k as "x64" | "arm64"]), origin: this.cfg.publicOrigin } : null,
    };
  }

  /** A one-time enrolment code for a new server (shown once). Using it revokes the current server. */
  @Post("agents")
  @HttpCode(201)
  async createAgent(@Req() req: FastifyRequest, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, NewAgent, body);
    const { agentId, code } = this.link.createEnrolment(data.name);
    this.audit.record("admin_agent_code_created", { user: session.user, agent: agentId, name: data.name });
    return { agentId, code, minutes: this.cfg.enrolMinutes, command: this.bundles.manifest() ? this.bundles.command(code) : null, commandWindows: this.bundles.manifest()?.bundles["win-x64"] ? this.bundles.commandWindows(code) : null };
  }

  @Post("agents/:id/revoke")
  async revokeAgent(@Req() req: FastifyRequest, @Param("id") id: string, @Body() body: unknown) {
    const { session } = await this.authorize(req, RevokeAgent, body);
    const agent = this.link.agents().find((a) => a.id === id);
    if (!agent || agent.status === "revoked") throw new HttpException("No such server, or it is already revoked.", 404);
    this.link.revoke(id);
    this.audit.record("admin_agent_revoked", { user: session.user, agent: id, name: agent.name });
    return { items: this.link.agents() };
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

    if (data.resetTwoFactor && before.twoFactor) this.auth.disableTwoFactor(id);
    const after = this.store.users.update(id, {
      role: data.role,
      disabled: data.disabled,
      passwordHash: data.password ? await hashPassword(data.password) : undefined,
    })!;
    this.audit.record("admin_user_updated", {
      user: session.user,
      target: before.username,
      before: { role: before.role, disabled: before.disabled, twoFactor: before.twoFactor },
      after: { role: after.role, disabled: after.disabled, twoFactor: after.twoFactor },
      passwordChanged: !!data.password,
    });

    // Disabled, new password or 2FA reset: end their sessions (keep the admin's own current one).
    if (data.disabled === true || data.password || data.resetTwoFactor) this.endSessions(after.id, session);
    if (data.disabled === true) this.conversations.stopAllOf(after.id);
    return publicUser(after);
  }

  @Get("workspaces")
  async listWorkspaces(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    return this.workspacesView();
  }

  @Post("workspaces")
  @HttpCode(201)
  async createWorkspace(@Req() req: FastifyRequest, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, CreateWorkspace, body);
    const w = await this.workspaceChange(() =>
      this.workspaces.create({ name: data.name, path: data.path, mode: data.mode, writeExtensions: data.writeExtensions, mcpServers: data.mcpServers, maxMode: data.maxMode, commands: data.commands, commandHosts: data.commandHosts, taskLimits: data.taskLimits }),
    );
    this.audit.record("admin_workspace_created", { user: session.user, workspace: workspaceAudit(w) });
    return this.workspacesView();
  }

  @Patch("workspaces/:id")
  async updateWorkspace(@Req() req: FastifyRequest, @Param("id") rawId: string, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, UpdateWorkspace, body);
    const { confirmPassword: _c, ...changes } = data;
    const { before, after } = await this.workspaceChange(() => this.workspaces.update(Number(rawId), changes));
    if (after.maxMode !== before.maxMode) this.conversations.capWorkspace(after.id, after.maxMode);
    this.audit.record("admin_workspace_updated", { user: session.user, before: workspaceAudit(before), after: workspaceAudit(after) });
    return this.workspacesView();
  }

  private async workspaceChange<T>(fn: () => T | Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof WorkspaceError) throw new HttpException(err.message, err.status);
      throw err;
    }
  }

  /** Workspaces with their server paths (admins only), the agent's roots, and folders in the roots that could become one. */
  private workspacesView() {
    return this.workspaces.adminView();
  }

  /**
   * Every tool the AI can be given, and which workspaces offer it now. The agent reads each
   * workspace's own tools (starting its MCP servers if idle; they stop again when idle),
   * so it matches what an instruction would get. Archived workspaces are left out.
   */
  @Get("tools")
  async tools(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    try {
      return await this.link.request("tool_catalog");
    } catch (err) {
      if (err instanceof AgentError) throw new HttpException(err.message, err.status);
      throw err;
    }
  }


  /** The rules, and what the agent may reach (scope, Outpost's own files, allowed secrets). */
  @Get("rules")
  async rules(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    return this.agentCall(() => this.link.request("rules_list"));
  }

  /** What the admin's passkey must sign for a change that loosens the rules ({ required: false } when none). */
  @Post("rules/challenge")
  @HttpCode(200)
  async rulesChallenge(@Req() req: FastifyRequest, @Body() body: unknown) {
    const session = requireAdmin(this.auth, req);
    const p = RulesChallenge.safeParse(body);
    if (!p.success) throw new HttpException(p.error.issues[0]?.message ?? "Invalid request.", 400);
    return this.agentCall(() => this.link.request("rules_challenge", { user: session.user, change: p.data.change }));
  }

  /** Add or remove a rule: password again, and the passkey's signature when it loosens anything (checked on the agent). */
  @Post("rules")
  @HttpCode(200)
  async changeRules(@Req() req: FastifyRequest, @Body() body: unknown) {
    const { session, data } = await this.authorize(req, RulesApply, body);
    const r = await this.agentCall(() =>
      this.link.request<{ rules: unknown[] }>("rules_change", { user: session.user, change: data.change, challenge: data.challenge, assertion: data.assertion }),
    );
    this.audit.record("admin_rules_changed", { user: session.user, change: data.change, signed: !!data.assertion });
    return r;
  }

  private async agentCall<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof AgentError) throw new HttpException(err.message, err.status);
      throw err;
    }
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
      models: { known: [...MODEL_NAMES], keyAllows: this.link.keyModels, allowed: s.allowedModels, default: s.defaultModel },
      retentionDays: s.retentionDays,
      maxRetentionDays: this.store.settings.limits.maxRetentionDays,
    };
  }

  private endSessions(userId: number, admin: Session) {
    for (const token of this.auth.endSessionsOf(userId, admin.token)) this.ws.closeSession(token);
  }
}
