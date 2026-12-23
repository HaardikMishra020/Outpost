/**
 * Workspaces on this server: the folders conversations work in.
 *
 * Two layers. This agent's config lists the workspace roots (OUTPOST_WORKSPACE_ROOTS);
 * only that file can widen them. The gateway's admin page adds and changes
 * workspaces and sends them here; the agent checks every one again against its
 * own limits (inside a root, an existing folder, file types and MCP servers it
 * allows) and refuses to work in one that fails.
 *
 * Every workspace gets its own PathGuard and, on first use, its own Filesystem
 * MCP server process, plus one process for each extra MCP server (mcp.json)
 * turned on for it; all are stopped again when it has been idle for a while.
 */
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Inject, Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import {
  DEFAULT_LIMITS,
  FilesystemBridge,
  checkName,
  filesystemServer,
  isInside,
  isProtectedName,
  McpServer,
  outpostTools,
  PathGuard,
  PolicyBridge,
  capLimits,
  type AccessScope,
  type AgentTool,
  type TaskLimits,
} from "@outpost/agent";
import type { WorkspaceDef } from "@outpost/shared";
import { checkEnvironmentTool, runCommandTool, type CommandContext } from "./commands/command-tools.js";
import { hostAllowed } from "./commands/net-gate.js";
import { Sandbox } from "./commands/sandbox.js";
import { CONFIG, type ServerConfig } from "./config.js";
import { loadMcpConfig, type McpServerDef } from "./mcp-config.js";
import { RulesService } from "./rules.service.js";
import { findShell, shellTool, type FoundShell } from "./commands/shell-tool.js";

export type Workspace = WorkspaceDef;

/** A refusal with a message for the person (admin page or chat). */
export class WorkspaceError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 403 | 404 | 409 = 400,
  ) {
    super(message);
  }
}

/** A workspace in use: its guard and tools. Hand it back with release(). */
export type Runtime = {
  workspace: Workspace;
  guard: PathGuard;
  tools: AgentTool[];
  /** When commands are on here: what a task needs for its own programs (start_process...). */
  commands: CommandContext | null;
  /** MCP server processes to stop when the workspace goes idle. */
  bridges: { close(): Promise<void> }[];
  users: number;
  lastUsed: number;
  stale: boolean;
};

/** What the admin page shows for an extra MCP server. Never its command or environment. */
export type McpServerView = { id: string; label: string; description: string; installed: boolean; install?: string; tools: string[] };

const IDLE_MS = 10 * 60_000;

@Injectable()
export class WorkspacesService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger("Workspaces");
  private readonly runtimes = new Map<number, Promise<Runtime>>();
  private defs = new Map<number, Workspace>();
  private realRoots: string[] = [];
  private mcpDefs: McpServerDef[] = [];
  private idleTimer?: NodeJS.Timeout;
  private sandbox: Sandbox | null = null;
  private shell: FoundShell = { path: null, reason: "starting" };
  private scope: AccessScope = { roots: [], floor: [], secretsAllowed: [] };

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly rules: RulesService,
  ) {
    // New rules apply from the next instruction: every workspace gets fresh guards and tools.
    this.rules.onChange(() => {
      for (const id of [...this.runtimes.keys()]) this.invalidate(id);
    });
  }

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
    const real = async (p: string) => (await fs.realpath(p).catch(() => null)) ?? path.resolve(p);
    this.scope = {
      roots: this.realRoots,
      floor: [...new Set([...this.cfg.floor, ...(await Promise.all(this.cfg.floor.map(real)))])],
      secretsAllowed: await Promise.all(this.cfg.secretsAllowed.map(real)),
    };
    this.logger.log(`Scope (what Outpost may reach): ${this.realRoots.join(", ") || "(none)"}; never: Outpost's own files (${this.scope.floor.length} paths)`);
    if (this.scope.secretsAllowed.length) this.logger.warn(`Secrets the AI may read (OUTPOST_SECRETS_ALLOW): ${this.scope.secretsAllowed.join(", ")}`);
    this.shell = await findShell(this.cfg.shell);
    this.logger.log(this.shell.path ? `Shell tool: ${this.shell.path}, as ${os.userInfo().username}` : `Shell tool is off: ${this.shell.reason}.`);
    if (this.cfg.oldMaxSteps) {
      this.logger.warn("OUTPOST_MAX_STEPS is no longer used: task limits are set per workspace on the admin page, within OUTPOST_TASK_MAX_STEPS.");
    }

    this.sandbox = await Sandbox.detect(this.cfg.commandSandbox);
    if (this.sandbox.kind === "bwrap") this.logger.log(`Commands: in a bubblewrap sandbox; sites workspaces may allow: ${this.cfg.commandHosts.join(", ") || "none"}`);
    else if (this.sandbox.kind === "none") this.logger.warn("Commands run WITHOUT A SANDBOX (OUTPOST_COMMAND_SANDBOX=none): with the agent's own access, and no network rules. Development only.");
    else this.logger.log(`Commands are off: ${this.sandbox.reason}.`);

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

  /**
   * The gateway's workspaces (on connect and after each change). A workspace whose
   * definition changed gets fresh tools at its next use; running instructions finish first.
   */
  setDefinitions(items: Workspace[]) {
    const next = new Map(items.map((w) => [w.id, w]));
    for (const [id, old] of this.defs) {
      const now = next.get(id);
      if (!now || JSON.stringify(now) !== JSON.stringify(old)) this.invalidate(id);
    }
    this.defs = next;
  }

  all(): Workspace[] {
    return [...this.defs.values()];
  }

    definition(id: number): Workspace | null {
    return this.defs.get(id) ?? null;
  }

  /** Why each known workspace can't be used, or null. */
  async problems(): Promise<Record<number, string | null>> {
    const out: Record<number, string | null> = {};
    for (const w of this.defs.values()) out[w.id] = await this.problem(w);
    return out;
  }

  /** Folders in the roots that could become a workspace (for the admin page). */
  async suggestions(): Promise<string[]> {
    const used = new Set([...this.defs.values()].map((w) => w.path));
    const out: string[] = [];
    const ok = (p: string) => !used.has(p) && !this.scope.floor.some((f) => isInside(f, p) || isInside(p, f));
    for (const root of this.realRoots) {
      // With the whole system in scope, suggest where projects usually live.
      const bases = path.parse(root).root === root ? ["/srv", "/var/www", "/opt", "/home"].map((b) => path.resolve(root, b)) : [root];
      for (const base of bases) {
        if (base !== root && ok(base) && (await fs.stat(base).then((s) => s.isDirectory(), () => false))) out.push(base);
        else if (base === root && ok(root)) out.push(root);
        const entries = await fs.readdir(base, { withFileTypes: true }).catch(() => []);
        for (const e of entries) {
          const full = path.join(base, e.name);
          if (e.isDirectory() && !isProtectedName(e.name) && ok(full)) out.push(full);
        }
      }
    }
    return out.slice(0, 200);
  }

  /**
   * A workspace the admin page wants to add or change, checked against this
   * agent's limits. Returns the cleaned values to store; throws a WorkspaceError.
   */
  async check(input: {
    path?: string;
    writeExtensions: string[] | null;
    mcpServers: string[];
    commands?: boolean;
    commandHosts?: string[];
    taskLimits?: TaskLimits | null;
  }) {
    const commands = input.commands ?? false;
    if (commands && !this.sandbox?.available && !this.shell.path) {
      throw new WorkspaceError(`Commands can't be turned on: ${this.sandbox?.reason ?? "not ready"}; and the shell: ${this.shell.reason}.`);
    }
    return {
      path: input.path === undefined ? null : await this.checkPath(input.path),
      writeExtensions: this.checkExtensions(input.writeExtensions),
      mcpServers: this.checkMcpServers(input.mcpServers),
      commands,
      commandHosts: this.checkHosts(input.commandHosts ?? []),
      taskLimits: this.checkLimits(input.taskLimits ?? null),
    };
  }

  /** Task limits: whole numbers within this agent's caps (OUTPOST_TASK_MAX_*). Null: the defaults. */
  checkLimits(l: TaskLimits | null): TaskLimits | null {
    if (l === null) return null;
    const caps = this.cfg.taskLimitCaps;
    const words: Record<keyof TaskLimits, string> = { steps: "steps", tokens: "tokens", minutes: "minutes" };
    for (const k of ["steps", "tokens", "minutes"] as const) {
      const v = l[k];
      if (!Number.isInteger(v) || v < 1) throw new WorkspaceError(`Give a whole number above 0 for ${words[k]}.`);
      if (v > caps[k]) throw new WorkspaceError(`This server allows at most ${caps[k]} ${words[k]} per task (OUTPOST_TASK_MAX_${k.toUpperCase()}).`);
    }
    return { steps: l.steps, tokens: l.tokens, minutes: l.minutes };
  }

  /** The limits a task in this workspace runs with. */
  limitsFor(w: Workspace): TaskLimits {
    return capLimits(w.taskLimits, this.cfg.taskLimitCaps);
  }

  /** What the admin page shows about task limits. */
  get taskLimits() {
    return { defaults: capLimits(null, this.cfg.taskLimitCaps), caps: this.cfg.taskLimitCaps };
  }

  /** Sites for commands: only within the server's own list (OUTPOST_COMMAND_HOSTS). */
  checkHosts(list: string[]): string[] {
    const clean = [...new Set(list.map((h) => h.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "")).filter(Boolean))];
    const bad = clean.filter((h) => !/^\.?[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/.test(h));
    if (bad.length) throw new WorkspaceError(`Not a site name: ${bad.join(", ")}. Give names like pypi.org.`);
    const server = this.cfg.commandHosts;
    const extra = clean.filter((h) => !server.includes(h) && (h.startsWith(".") || !hostAllowed(h, server)));
    if (extra.length) {
      throw new WorkspaceError(`The server does not let commands reach ${extra.join(", ")}. Its list (OUTPOST_COMMAND_HOSTS): ${server.join(", ") || "none"}.`);
    }
    return clean;
  }

  /** What the admin page shows about commands on this server. */
  get commands() {
    const s = this.sandbox;
    return {
      sandbox: s?.kind ?? "off",
      reason: s?.reason ?? null,
      hosts: this.cfg.commandHosts,
      maxSeconds: this.cfg.commandMaxSeconds,
      shell: this.shell.path ? { available: true, user: os.userInfo().username } : { available: false, reason: this.shell.reason },
    };
  }

  /** The shell tool's language here, for what the AI is told. */
  get shellKind() {
    return this.shell.path ? this.shell.kind : null;
  }

  /** What the admin page shows about access: the scope, the floor, allowed secrets and system folders with undo. */
  get access() {
    return {
      scope: this.scope.roots,
      floor: this.scope.floor.filter((p, i, all) => all.indexOf(p) === i),
      secretsAllowed: this.scope.secretsAllowed,
      systemSnapshots: this.cfg.systemSnapshots,
      runsAs: os.userInfo().username,
    };
  }

  /** The scope, floor and allowed secrets (real paths). */
  get accessScope(): AccessScope {
    return this.scope;
  }

  /** A guard for a system folder (undo of a change there). */
  areaGuard(area: string): Promise<PathGuard> {
    return PathGuard.create(area, { ...this.scope, roots: [area] }, null);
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
      throw new WorkspaceError("That folder is outside what this server lets Outpost reach (OUTPOST_SCOPE in its settings).");
    }
    // Outpost's own files: never a working folder, and never inside one (its snapshots would copy them).
    if (this.scope.floor.some((f) => isInside(f, real))) throw new WorkspaceError("That folder is Outpost's own, so it can't be a workspace.");
    if (this.scope.floor.some((f) => isInside(real, f) && f !== real)) {
      throw new WorkspaceError("That folder holds Outpost's own files, so it can't be a workspace. Pick a folder inside it.");
    }
    const strict = this.realRoots.length === 1 && path.parse(this.realRoots[0]!).root !== this.realRoots[0];
    for (const segment of path.relative(root, real).split(path.sep).filter(Boolean)) {
      const bad = strict ? checkName(segment) : isProtectedName(segment) ? `"${segment}" is a protected name` : null;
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

  checkExtensions(list: string[] | null): string[] | null {
    if (list === null) return null;
    const clean = [...new Set(list.map((e) => e.trim().replace(/^\./, "").toLowerCase()).filter(Boolean))];
    const server = this.serverWriteExtensions;
    // "*" on the server: any type may be listed (a workspace narrows it); "*" in a workspace only if the server has it.
    const extra = server.includes("*") ? [] : clean.filter((e) => !server.includes(e));
    if (extra.length) throw new WorkspaceError(`The server does not allow writing these file types: ${extra.join(", ")}.`);
    if (!clean.length) throw new WorkspaceError("Pick at least one file type, or make the workspace read-only.");
    return clean;
  }

  /** Only servers listed in mcp.json; the admin page can't add one. */
  checkMcpServers(ids: string[]): string[] {
    const clean = [...new Set(ids)];
    const unknown = clean.filter((id) => !this.mcpDefs.some((d) => d.id === id));
    if (unknown.length) throw new WorkspaceError(`Not in the server's mcp.json: ${unknown.join(", ")}.`);
    return clean;
  }

  // ---------- use ----------

  /** A guard for the file browser; no MCP server needed. */
  async guard(id: number): Promise<{ workspace: Workspace; guard: PathGuard }> {
    const w = this.defs.get(id);
    if (!w) throw new WorkspaceError("No such workspace.", 404);
    const problem = await this.problem(w);
    if (problem) throw new WorkspaceError(`This workspace can't be used: ${problem}.`, 409);
    return { workspace: w, guard: await PathGuard.create(w.path, this.scope, this.rules.set) };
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
      // The file tools reach the whole scope; Outpost's guard decides every path before the server sees it.
      const b = new FilesystemBridge(
        filesystemServer(this.scope.roots, (line) => this.logger.log(`[${workspace.name}] ${line}`), guard.root),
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
    let commands: CommandContext | null = null;
    if (workspace.commands && workspace.mode === "write" && this.sandbox?.available) {
      // Checked again here: the agent's own list may have shrunk since the admin saved it.
      const hosts = workspace.commandHosts.filter((h) => this.cfg.commandHosts.includes(h) || (!h.startsWith(".") && hostAllowed(h, this.cfg.commandHosts)));
      commands = { sandbox: this.sandbox, guard, hosts, maxSeconds: this.cfg.commandMaxSeconds, shell: !!this.shell.path };
      tools = [...tools, checkEnvironmentTool(commands), runCommandTool(commands)];
    }
    if (workspace.commands && workspace.mode === "write" && this.shell.path) {
      tools = [
        ...tools,
        shellTool({
          shell: this.shell.path,
          kind: this.shell.kind,
          guard,
          scope: this.scope,
          rules: () => this.rules.set,
          home: this.cfg.commandHome,
          maxSeconds: this.cfg.commandMaxSeconds,
          user: os.userInfo().username,
        }),
      ];
    }
    this.logger.log(`Workspace "${workspace.name}" (${workspace.mode}): ${tools.map((t) => t.name).join(", ")}`);
    return { workspace, guard, tools, commands, bridges, users: 0, lastUsed: Date.now(), stale: false };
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
  invalidate(id: number) {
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
