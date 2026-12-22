/**
 * Workspaces: the folders conversations work in.
 *
 * Two layers. The server config lists the workspace roots (OUTPOST_WORKSPACE_ROOTS);
 * only that file can widen them. The admin page adds, renames, archives and
 * changes workspaces, but only folders that already exist inside a root.
 *
 * Every workspace gets its own PathGuard and, on first use, its own Filesystem
 * MCP server process, plus one process for each extra MCP server (mcp.json)
 * turned on for it; all are stopped again when it has been idle for a while.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { Inject, Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import {
  DEFAULT_LIMITS,
  FilesystemBridge,
  checkName,
  filesystemServer,
  isInside,
  McpServer,
  outpostTools,
  PathGuard,
  PolicyBridge,
  type AgentTool,
} from "@outpost/agent";
import type { MaxMode, WorkspaceInfo } from "@outpost/shared";
import { CONFIG, type ServerConfig } from "../config.js";
import { Store } from "../db/store.js";
import { WORKSPACE_NAME_RE, type Workspace, type WorkspaceMode } from "../db/workspaces.js";
import { loadMcpConfig, type McpServerDef } from "../mcp/mcp-config.js";

/** A refusal with a message for the person (admin page or chat). */
export class WorkspaceError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 404 | 409 = 400,
  ) {
    super(message);
  }
}

/** A workspace in use: its guard and tools. Hand it back with release(). */
export type Runtime = {
  workspace: Workspace;
  guard: PathGuard;
  tools: AgentTool[];
  /** MCP server processes to stop when the workspace goes idle. */
  bridges: { close(): Promise<void> }[];
  users: number;
  lastUsed: number;
  stale: boolean;
};

/** What the admin page shows for a workspace. */
export type WorkspaceAdminView = Workspace & { available: boolean; problem: string | null };

/** What the admin page shows for an extra MCP server. Never its command or environment. */
export type McpServerView = { id: string; label: string; description: string; installed: boolean; install?: string; tools: string[] };

const IDLE_MS = 10 * 60_000;

@Injectable()
export class WorkspacesService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger("Workspaces");
  private readonly runtimes = new Map<number, Promise<Runtime>>();
  private readonly listeners = new Set<() => void>();
  private realRoots: string[] = [];
  private mcpDefs: McpServerDef[] = [];
  private idleTimer?: NodeJS.Timeout;

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly store: Store,
  ) {}

  async onModuleInit() {
    // A broken mcp.json stops the start: better than silently running without its policies.
    this.mcpDefs = loadMcpConfig(this.cfg.mcpConfig);
    for (const d of this.mcpDefs) {
      this.logger.log(`MCP server "${d.id}" from mcp.json: ${d.installed ? Object.keys(d.tools).join(", ") : "not installed"}`);
    }
    for (const root of this.cfg.workspaceRoots) {
      const real = await fs.realpath(root).catch(() => null);
      if (real) this.realRoots.push(real);
      else this.logger.warn(`Workspace root ${root} does not exist; workspaces inside it are unavailable.`);
    }
    this.logger.log(`Workspace roots: ${this.realRoots.join(", ") || "(none)"}`);

    const repo = this.store.workspaces;
    if (repo.count() === 0 && this.cfg.firstWorkspace) {
      const real = await this.checkPath(this.cfg.firstWorkspace);
      const name = this.freeName(path.basename(real));
      repo.create({ name, path: real, mode: "write", writeExtensions: null });
      this.logger.log(`Created the first workspace "${name}" from OUTPOST_ALLOWED_ROOT.`);
    }
    const first = repo.list().sort((a, b) => a.id - b.id)[0];
    if (first) repo.adoptOrphanConversations(first.id);

    this.idleTimer = setInterval(() => void this.stopIdle(), 60_000);
    this.idleTimer.unref();
  }

  async onModuleDestroy() {
    clearInterval(this.idleTimer);
    const all = [...this.runtimes.values()];
    this.runtimes.clear();
    await Promise.all(all.map((p) => p.then((rt) => closeAll(rt)).catch(() => undefined)));
  }

  /** The extra MCP servers from mcp.json. */
  get mcpServers(): McpServerView[] {
    return this.mcpDefs.map((d) => ({
      id: d.id,
      label: d.label,
      description: d.description,
      installed: d.installed,
      install: d.installed ? undefined : d.install,
      tools: Object.keys(d.tools),
    }));
  }

  /** Called when workspaces change, so open tabs can be told. */
  onChange(fn: () => void) {
    this.listeners.add(fn);
  }

  /** File types the server allows the agent to write; a workspace can only narrow this. */
  get serverWriteExtensions(): string[] {
    return this.cfg.writeExtensions.length ? this.cfg.writeExtensions : DEFAULT_LIMITS.writeExtensions;
  }

  get roots(): string[] {
    return [...this.realRoots];
  }

  // ---------- checks ----------

  /**
   * An admin-supplied folder: must exist, be a folder, sit inside a workspace
   * root (after following links) and have no protected name on the way.
   * Returns the real path.
   */
  async checkPath(input: string): Promise<string> {
    const raw = input.trim();
    if (!raw || !path.isAbsolute(raw)) throw new WorkspaceError("Give the full path of the folder.");
    if (raw.includes("\0") || /^[\\/]{2}/.test(raw)) throw new WorkspaceError("That kind of path is not allowed.");
    const real = await fs.realpath(raw).catch(() => null);
    if (!real) throw new WorkspaceError("That folder does not exist. Create it on the server first.");
    const stat = await fs.stat(real);
    if (!stat.isDirectory()) throw new WorkspaceError("That is a file, not a folder.");
    if (path.parse(real).root === real) throw new WorkspaceError("A drive or file-system root cannot be a workspace.");
    const root = this.realRoots.find((r) => isInside(r, real));
    if (!root) {
      throw new WorkspaceError(
        "That folder is not inside a workspace root. The roots are set in the server's configuration (OUTPOST_WORKSPACE_ROOTS).",
      );
    }
    for (const segment of path.relative(root, real).split(path.sep).filter(Boolean)) {
      const bad = checkName(segment);
      if (bad) throw new WorkspaceError(`That folder cannot be used: ${bad}.`);
    }
    return real;
  }

  /** Why a workspace can't be used right now, or null. */
  async problem(w: Workspace): Promise<string | null> {
    if (w.archived) return "archived";
    try {
      const real = await this.checkPath(w.path);
      if (real !== w.path) return "the folder now leads somewhere else";
      return null;
    } catch (err) {
      return err instanceof WorkspaceError ? err.message : String(err);
    }
  }

  // ---------- lists ----------

  /** For users: names only, never server paths. */
  async infos(): Promise<WorkspaceInfo[]> {
    return Promise.all(
      this.store.workspaces.list().map(async (w) => ({
        id: w.id,
        name: w.name,
        mode: w.mode,
        maxMode: w.maxMode,
        archived: w.archived,
        available: (await this.problem(w)) === null,
      })),
    );
  }

  async adminList(): Promise<WorkspaceAdminView[]> {
    return Promise.all(
      this.store.workspaces.list().map(async (w) => {
        const problem = await this.problem(w);
        return { ...w, available: problem === null, problem };
      }),
    );
  }

  /** The workspace a new conversation should use: the one asked for if usable, else the first usable one. */
  async pickForNew(requested?: number): Promise<Workspace | null> {
    // Asked for one that can't be used: don't silently pick another.
    const candidates = this.store.workspaces.list().filter((w) => !w.archived && (requested === undefined || w.id === requested));
    for (const w of candidates) if ((await this.problem(w)) === null) return w;
    return null;
  }

  // ---------- admin changes ----------

  async create(input: {
    name: string;
    path: string;
    mode: WorkspaceMode;
    writeExtensions: string[] | null;
    mcpServers?: string[];
    maxMode?: MaxMode;
  }): Promise<Workspace> {
    const name = this.checkName(input.name);
    const real = await this.checkPath(input.path);
    if (this.store.workspaces.byPath(real)) throw new WorkspaceError("That folder is already a workspace.", 409);
    const w = this.store.workspaces.create({
      name,
      path: real,
      mode: input.mode,
      writeExtensions: this.checkExtensions(input.writeExtensions),
      mcpServers: this.checkMcpServers(input.mcpServers ?? []),
      maxMode: input.maxMode,
    });
    this.changed();
    return w;
  }

  update(
    id: number,
    changes: { name?: string; mode?: WorkspaceMode; writeExtensions?: string[] | null; mcpServers?: string[]; maxMode?: MaxMode; archived?: boolean },
  ): { before: Workspace; after: Workspace } {
    const before = this.store.workspaces.byId(id);
    if (!before) throw new WorkspaceError("No such workspace.", 404);
    const after = this.store.workspaces.update(id, {
      ...changes,
      ...(changes.name !== undefined ? { name: this.checkName(changes.name, id) } : {}),
      ...(changes.writeExtensions !== undefined ? { writeExtensions: this.checkExtensions(changes.writeExtensions) } : {}),
      ...(changes.mcpServers !== undefined ? { mcpServers: this.checkMcpServers(changes.mcpServers) } : {}),
    })!;
    // Tools depend on mode, file types and MCP servers; an archived workspace has none.
    this.invalidate(id);
    this.changed();
    return { before, after };
  }

  private checkName(raw: string, exceptId?: number): string {
    const name = raw.trim();
    if (!WORKSPACE_NAME_RE.test(name)) throw new WorkspaceError("Use 1 to 40 letters, digits, spaces, dots, dashes or underscores for the name.");
    const other = this.store.workspaces.byName(name);
    if (other && other.id !== exceptId) throw new WorkspaceError("Another workspace already has that name.", 409);
    return name;
  }

  private checkExtensions(list: string[] | null): string[] | null {
    if (list === null) return null;
    const clean = [...new Set(list.map((e) => e.trim().replace(/^\./, "").toLowerCase()).filter(Boolean))];
    const server = this.serverWriteExtensions;
    const extra = clean.filter((e) => !server.includes(e));
    if (extra.length) throw new WorkspaceError(`The server does not allow writing these file types: ${extra.join(", ")}.`);
    if (!clean.length) throw new WorkspaceError("Pick at least one file type, or make the workspace read-only.");
    return clean;
  }

  /** Only servers listed in mcp.json; the admin page can't add one. */
  private checkMcpServers(ids: string[]): string[] {
    const clean = [...new Set(ids)];
    const unknown = clean.filter((id) => !this.mcpDefs.some((d) => d.id === id));
    if (unknown.length) throw new WorkspaceError(`Not in the server's mcp.json: ${unknown.join(", ")}.`);
    return clean;
  }

  private freeName(base: string): string {
    let name = base.replace(/[^\p{L}\p{N} ._-]/gu, "_").slice(0, 36) || "Workspace";
    for (let i = 2; this.store.workspaces.byName(name); i++) name = `${name.replace(/ \d+$/, "")} ${i}`;
    return name;
  }

  private changed() {
    for (const fn of this.listeners) fn();
  }

  // ---------- use ----------

  /** A guard for the file browser; no MCP server needed. */
  async guard(id: number): Promise<{ workspace: Workspace; guard: PathGuard }> {
    const w = this.store.workspaces.byId(id);
    if (!w) throw new WorkspaceError("No such workspace.", 404);
    const problem = await this.problem(w);
    if (problem) throw new WorkspaceError(`This workspace can't be used: ${problem}.`, 409);
    return { workspace: w, guard: await PathGuard.create(w.path) };
  }

  /** The guard and tools for running an instruction. Always pair with release(). */
  async acquire(id: number): Promise<Runtime> {
    let pending = this.runtimes.get(id);
    if (!pending) {
      pending = this.start(id);
      this.runtimes.set(id, pending);
      pending.catch(() => this.runtimes.delete(id));
    }
    const rt = await pending;
    rt.users++;
    rt.lastUsed = Date.now();
    return rt;
  }

  release(rt: Runtime) {
    rt.users = Math.max(0, rt.users - 1);
    rt.lastUsed = Date.now();
    if (rt.stale && rt.users === 0) void closeAll(rt);
  }

  private async start(id: number): Promise<Runtime> {
    const { workspace, guard } = await this.guard(id);
    const limits = { ...DEFAULT_LIMITS, writeExtensions: workspace.writeExtensions ?? this.serverWriteExtensions };
    let tools: AgentTool[] | null = null;
    const bridges: { close(): Promise<void> }[] = [];
    if (this.cfg.mcpFilesystem) {
      const b = new FilesystemBridge(
        filesystemServer(guard.root, (line) => this.logger.log(`[${workspace.name}] ${line}`)),
        guard,
        limits,
      );
      try {
        tools = await b.tools();
        bridges.push(b);
      } catch (err) {
        await b.close().catch(() => undefined);
        this.logger.warn(`Filesystem MCP server did not start for "${workspace.name}" (${String(err)}); using the built-in folder tools.`);
      }
    }
    tools ??= outpostTools(guard);
    if (workspace.mode === "read") tools = tools.filter((t) => !t.writes);
    tools = [...tools, ...(await this.extraTools(workspace, guard, bridges, tools))];
    this.logger.log(`Workspace "${workspace.name}" (${workspace.mode}): ${tools.map((t) => t.name).join(", ")}`);
    return { workspace, guard, tools, bridges, users: 0, lastUsed: Date.now(), stale: false };
  }

  /** Read tools of the extra MCP servers turned on for this workspace. One that fails to start is left out. */
  private async extraTools(workspace: Workspace, guard: PathGuard, bridges: { close(): Promise<void> }[], have: AgentTool[]) {
    const out: AgentTool[] = [];
    const taken = new Set(have.map((t) => t.name));
    for (const id of workspace.mcpServers) {
      const def = this.mcpDefs.find((d) => d.id === id);
      if (!def?.installed) {
        this.logger.warn(`MCP server "${id}" is turned on for "${workspace.name}" but ${def ? "not installed" : "no longer in mcp.json"}.`);
        continue;
      }
      const log = (line: string) => this.logger.log(`[${workspace.name}] ${line}`);
      const server = new McpServer({ name: def.id, command: def.command, args: def.args, env: def.env, cwd: guard.root, log });
      const bridge = new PolicyBridge(server, guard, def.tools, log);
      try {
        for (const t of await bridge.tools()) {
          if (taken.has(t.name)) {
            log(`[${def.id}] not offering ${t.name}: another tool already has that name`);
            continue;
          }
          taken.add(t.name);
          out.push(t);
        }
        bridges.push(bridge);
      } catch (err) {
        await bridge.close().catch(() => undefined);
        this.logger.warn(`MCP server "${id}" did not start for "${workspace.name}" (${String(err)}); its tools are left out.`);
      }
    }
    return out;
  }

  /** Drop a workspace's tools so the next instruction gets fresh ones; running ones finish first. */
  private invalidate(id: number) {
    const pending = this.runtimes.get(id);
    if (!pending) return;
    this.runtimes.delete(id);
    void pending
      .then((rt) => {
        rt.stale = true;
        if (rt.users === 0) return closeAll(rt);
      })
      .catch(() => undefined);
  }

  private async stopIdle() {
    const cutoff = Date.now() - IDLE_MS;
    for (const [id, pending] of this.runtimes) {
      const rt = await pending.catch(() => null);
      if (rt && rt.users === 0 && rt.lastUsed < cutoff && this.runtimes.get(id) === pending) {
        this.runtimes.delete(id);
        await closeAll(rt);
        this.logger.log(`Stopped the idle tools of "${rt.workspace.name}".`);
      }
    }
  }
}

function closeAll(rt: Runtime) {
  return Promise.all(rt.bridges.map((b) => b.close().catch(() => undefined))).then(() => undefined);
}
