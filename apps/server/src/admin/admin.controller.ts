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
import fs from "node:fs/promises";
import path from "node:path";
import { Body, Controller, Get, HttpCode, HttpException, Param, Patch, Post, Put, Req } from "@nestjs/common";
import { DEFAULT_DELETE_MAX_FILES, deleteTool, isProtectedName, type AgentTool } from "@outpost/agent";
import { MAX_MODES, MODEL_NAMES } from "@outpost/shared";
import type { FastifyRequest } from "fastify";
import { z } from "zod";
import { GatewayStatusService } from "../agent/gateway-status.service.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService, CONFIRM_ERRORS, type Session } from "../auth/auth.service.js";
import { requireAdmin } from "../auth/guards.js";
import { hashPassword } from "../auth/password.js";
import { Store } from "../db/store.js";
import { USERNAME_RE, type User } from "../db/users.js";
import type { Workspace } from "../db/workspaces.js";
import { SnapshotsService } from "../snapshots/snapshots.service.js";
import { WorkspaceError, WorkspacesService } from "../workspaces/workspaces.service.js";
import { buildCatalog, type CatalogSource } from "./tool-catalog.js";
import { WsServer } from "../ws/ws.server.js";

const Confirm = { confirmPassword: z.string().min(1).max(200), confirmCode: z.string().max(40).optional() };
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
  /** Turn off the user's 2FA (lost phone and recovery codes). They can set it up again. */
  resetTwoFactor: z.literal(true).optional(),
});
const UpdateSettings = z.object({
  ...Confirm,
  allowedModels: z.array(z.enum(MODEL_NAMES)).min(1, "Allow at least one model."),
  defaultModel: z.enum(MODEL_NAMES),
  retentionDays: z.number().int(),
});

const Mode = z.enum(["read", "write"]);
const Extensions = z.array(z.string().max(16)).max(50).nullable();
const McpServers = z.array(z.string().max(40)).max(20);
const MaxModeField = z.enum(MAX_MODES);
const CreateWorkspace = z.object({
  ...Confirm,
  name: z.string().max(100),
  path: z.string().min(1, "Give the full path of the folder.").max(1024),
  mode: Mode,
  writeExtensions: Extensions,
  mcpServers: McpServers.optional(),
  maxMode: MaxModeField.optional(),
});
const UpdateWorkspace = z.object({
  ...Confirm,
  name: z.string().max(100).optional(),
  mode: Mode.optional(),
  writeExtensions: Extensions.optional(),
  mcpServers: McpServers.optional(),
  maxMode: MaxModeField.optional(),
  archived: z.boolean().optional(),
});

const workspaceAudit = (w: Workspace) => ({
  name: w.name,
  path: w.path,
  mode: w.mode,
  writeExtensions: w.writeExtensions,
  mcpServers: w.mcpServers,
  maxMode: w.maxMode,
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
    private readonly gatewayStatus: GatewayStatusService,
    private readonly workspaces: WorkspacesService,
    private readonly snapshots: SnapshotsService,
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
      this.workspaces.create({ name: data.name, path: data.path, mode: data.mode, writeExtensions: data.writeExtensions, mcpServers: data.mcpServers, maxMode: data.maxMode }),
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

  /** Workspaces with their server paths (admins only), the roots, and folders in the roots that could become one. */
  private async workspacesView() {
    const items = await this.workspaces.adminList();
    const used = new Set(items.map((w) => w.path));
    const suggestions: string[] = [];
    for (const root of this.workspaces.roots) {
      if (!used.has(root)) suggestions.push(root);
      const entries = await fs.readdir(root, { withFileTypes: true }).catch(() => []);
      for (const e of entries) {
        const full = path.join(root, e.name);
        if (e.isDirectory() && !isProtectedName(e.name) && !used.has(full)) suggestions.push(full);
      }
    }
    return {
      roots: this.workspaces.roots,
      serverWriteExtensions: this.workspaces.serverWriteExtensions,
      mcpServers: this.workspaces.mcpServers,
      items,
      suggestions: suggestions.slice(0, 200),
    };
  }

  /**
   * Every tool the AI can be given, and which workspaces offer it now. Read from each
   * workspace's own tools (starting its MCP servers if idle; they stop again when idle),
   * so it matches what an instruction would get. Archived workspaces are left out.
   */
  @Get("tools")
  async tools(@Req() req: FastifyRequest) {
    requireAdmin(this.auth, req);
    const servers = this.workspaces.mcpServers;
    const sources: CatalogSource[] = [
      {
        id: "files",
        label: "Files",
        description: "Outpost's own file tools. They work only inside the workspace folder, never on protected files such as .env.",
        installed: true,
        readOnly: false,
      },
      ...servers.map((m) => ({ id: m.id, label: m.label, description: m.description, installed: m.installed, readOnly: true })),
    ];
    const workspaces = [];
    for (const w of (await this.workspaces.adminList()).filter((w) => !w.archived)) {
      const tools: AgentTool[] = [];
      let undo = false;
      let problem = w.problem;
      if (w.available) {
        try {
          const rt = await this.workspaces.acquire(w.id);
          try {
            tools.push(...rt.tools);
            undo = (await this.snapshots.status(w)).available;
            // Same rule as when running an instruction: delete only where it can be undone.
            if (w.mode === "write" && undo) {
              tools.push(
                deleteTool(rt.guard, {
                  writeExtensions: w.writeExtensions ?? this.workspaces.serverWriteExtensions,
                  maxFiles: DEFAULT_DELETE_MAX_FILES,
                }) as AgentTool,
              );
            }
          } finally {
            this.workspaces.release(rt);
          }
        } catch (err) {
          problem = err instanceof Error ? err.message : String(err);
        }
      }
      workspaces.push({ id: w.id, name: w.name, mode: w.mode, available: w.available && !problem, problem, undo, tools });
    }
    return buildCatalog({ sources, serverTools: Object.fromEntries(servers.map((m) => [m.id, m.tools])), workspaces });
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
