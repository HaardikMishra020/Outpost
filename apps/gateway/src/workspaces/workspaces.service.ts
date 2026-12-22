/**
 * Workspaces as the gateway keeps them: names, folders and settings, stored
 * here and sent to the server's agent on every change.
 *
 * The gateway never looks at the folders. The agent checks each one against
 * its own limits (inside a workspace root from its config, an existing folder,
 * file types and MCP servers it allows) before the admin page can save it, and
 * again before it works in one. With no agent connected, no workspace can be used.
 */
import { Injectable, Logger, type OnModuleInit } from "@nestjs/common";
import type { MaxMode, WorkspaceInfo } from "@outpost/shared";
import { AgentError, AgentLinkService, NOT_CONNECTED } from "../agent/agent-link.service.js";
import { Store } from "../db/store.js";
import { WORKSPACE_NAME_RE, type TaskLimits, type Workspace, type WorkspaceChanges, type WorkspaceMode } from "../db/workspaces.js";

/** A refusal with a message for the person (admin page or chat). */
export class WorkspaceError extends Error {
  constructor(
    message: string,
    readonly status: number = 400,
  ) {
    super(message);
  }
}

/** What the admin page shows for a workspace. */
export type WorkspaceAdminView = Workspace & { available: boolean; problem: string | null };

/** What the admin page shows for an extra MCP server. Never its command or environment. */
export type McpServerView = { id: string; label: string; description: string; installed: boolean; install?: string; tools: string[] };

/** What the agent tells about its limits and the workspaces. */
type AgentInfo = {
  roots: string[];
  serverWriteExtensions: string[];
  mcpServers: McpServerView[];
  problems: Record<number, string | null>;
  suggestions: string[];
  /** Commands on the agent: its sandbox ("off" with a reason when there is none), and the sites workspaces may allow. */
  commands: { sandbox: "bwrap" | "none" | "off"; reason: string | null; hosts: string[]; maxSeconds: number };
  /** Task limits: the defaults, and the most a workspace may set. */
  taskLimits: { defaults: TaskLimits; caps: TaskLimits };
};

const OFFLINE: AgentInfo = {
  roots: [],
  serverWriteExtensions: [],
  mcpServers: [],
  problems: {},
  suggestions: [],
  commands: { sandbox: "off", reason: "the server's agent is not connected", hosts: [], maxSeconds: 0 },
  taskLimits: { defaults: { steps: 0, tokens: 0, minutes: 0 }, caps: { steps: 0, tokens: 0, minutes: 0 } },
};

@Injectable()
export class WorkspacesService implements OnModuleInit {
  private readonly logger = new Logger("Workspaces");
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly store: Store,
    private readonly link: AgentLinkService,
  ) {}

  onModuleInit() {
    const first = this.store.workspaces.list().sort((a, b) => a.id - b.id)[0];
    if (first) this.store.workspaces.adoptOrphanConversations(first.id);

    this.link.onHello(async (hello) => {
      // The very first start: the agent's OUTPOST_ALLOWED_ROOT becomes the first workspace.
      if (this.store.workspaces.count() === 0 && hello.firstWorkspace) {
        try {
          const checked = await this.link.request<{ path: string }>("check_workspace", {
            path: hello.firstWorkspace.path,
            writeExtensions: null,
            mcpServers: [],
          });
          const name = this.freeName(hello.firstWorkspace.name);
          const w = this.store.workspaces.create({ name, path: checked.path, mode: "write", writeExtensions: null });
          this.store.workspaces.adoptOrphanConversations(w.id);
          this.logger.log(`Created the first workspace "${name}" from the agent's OUTPOST_ALLOWED_ROOT.`);
        } catch (err) {
          this.logger.warn(`Could not create the first workspace: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      this.push();
    });
    this.link.onChange(() => this.changed());
  }

  /** Called when workspaces (or whether they can be used) change, so open tabs can be told. */
  onChange(fn: () => void) {
    this.listeners.add(fn);
  }

  byId(id: number): Workspace | null {
    return this.store.workspaces.byId(id);
  }

  private async agentInfo(): Promise<AgentInfo> {
    if (!this.link.connected) return OFFLINE;
    return this.link.request<AgentInfo>("info").catch((err) => {
      this.logger.warn(`agent info failed: ${String(err)}`);
      return OFFLINE;
    });
  }

  private problemOf(w: Workspace, info: AgentInfo): string | null {
    if (w.archived) return "archived";
    if (!this.link.connected) return NOT_CONNECTED;
    return info.problems[w.id] === undefined ? "the server's agent has not checked it yet" : info.problems[w.id]!;
  }

  // ---------- lists ----------

  /** For users: names only, never server paths. */
  async infos(): Promise<WorkspaceInfo[]> {
    const info = await this.agentInfo();
    return this.store.workspaces.list().map((w) => ({
      id: w.id,
      name: w.name,
      mode: w.mode,
      maxMode: w.maxMode,
      archived: w.archived,
      available: this.problemOf(w, info) === null,
    }));
  }

  async adminList(info?: AgentInfo): Promise<WorkspaceAdminView[]> {
    const i = info ?? (await this.agentInfo());
    return this.store.workspaces.list().map((w) => {
      const problem = this.problemOf(w, i);
      return { ...w, available: problem === null, problem };
    });
  }

  /** The admin page: workspaces with their server paths, the agent's roots and limits, and folders that could become one. */
  async adminView() {
    const info = await this.agentInfo();
    return {
      agent: { connected: this.link.connected, version: this.link.hello?.version ?? null },
      roots: info.roots,
      serverWriteExtensions: info.serverWriteExtensions,
      mcpServers: info.mcpServers,
      commands: info.commands ?? OFFLINE.commands,
      taskLimits: info.taskLimits ?? OFFLINE.taskLimits,
      items: await this.adminList(info),
      suggestions: info.suggestions,
    };
  }

  /** The workspace a new conversation should use: the one asked for if usable, else the first usable one. */
  async pickForNew(requested?: number): Promise<Workspace | null> {
    const info = await this.agentInfo();
    // Asked for one that can't be used: don't silently pick another.
    const candidates = this.store.workspaces.list().filter((w) => !w.archived && (requested === undefined || w.id === requested));
    return candidates.find((w) => this.problemOf(w, info) === null) ?? null;
  }

  // ---------- admin changes ----------

  async create(input: {
    name: string;
    path: string;
    mode: WorkspaceMode;
    writeExtensions: string[] | null;
    mcpServers?: string[];
    maxMode?: MaxMode;
    commands?: boolean;
    commandHosts?: string[];
    taskLimits?: TaskLimits | null;
  }): Promise<Workspace> {
    const name = this.checkName(input.name);
    const checked = await this.check({
      path: input.path,
      writeExtensions: input.writeExtensions,
      mcpServers: input.mcpServers ?? [],
      commands: input.commands ?? false,
      commandHosts: input.commandHosts ?? [],
      taskLimits: input.taskLimits ?? null,
    });
    if (this.store.workspaces.byPath(checked.path)) throw new WorkspaceError("That folder is already a workspace.", 409);
    const w = this.store.workspaces.create({
      name,
      path: checked.path,
      mode: input.mode,
      writeExtensions: checked.writeExtensions,
      mcpServers: checked.mcpServers,
      maxMode: input.maxMode,
      commands: checked.commands,
      commandHosts: checked.commandHosts,
      taskLimits: checked.taskLimits,
    });
    this.push();
    this.changed();
    return w;
  }

  async update(
    id: number,
    changes: WorkspaceChanges,
  ): Promise<{ before: Workspace; after: Workspace }> {
    const before = this.store.workspaces.byId(id);
    if (!before) throw new WorkspaceError("No such workspace.", 404);
    const name = changes.name !== undefined ? this.checkName(changes.name, id) : undefined;
    // File types, MCP servers and commands are the agent's to allow.
    const checked =
      changes.writeExtensions !== undefined || changes.mcpServers !== undefined || changes.commands !== undefined || changes.commandHosts !== undefined || changes.taskLimits !== undefined
        ? await this.check({
            writeExtensions: changes.writeExtensions ?? before.writeExtensions,
            mcpServers: changes.mcpServers ?? before.mcpServers,
            commands: changes.commands ?? before.commands,
            commandHosts: changes.commandHosts ?? before.commandHosts,
            taskLimits: changes.taskLimits !== undefined ? changes.taskLimits : before.taskLimits,
          })
        : null;
    const after = this.store.workspaces.update(id, {
      ...changes,
      ...(name !== undefined ? { name } : {}),
      ...(checked && changes.writeExtensions !== undefined ? { writeExtensions: checked.writeExtensions } : {}),
      ...(checked && changes.mcpServers !== undefined ? { mcpServers: checked.mcpServers } : {}),
      ...(checked && changes.commands !== undefined ? { commands: checked.commands } : {}),
      ...(checked && changes.commandHosts !== undefined ? { commandHosts: checked.commandHosts } : {}),
      ...(checked && changes.taskLimits !== undefined ? { taskLimits: checked.taskLimits } : {}),
    })!;
    this.push();
    this.changed();
    return { before, after };
  }

  /** The agent's verdict on a folder, file types, MCP servers and commands. */
  private async check(input: {
    path?: string;
    writeExtensions: string[] | null;
    mcpServers: string[];
    commands: boolean;
    commandHosts: string[];
    taskLimits: TaskLimits | null;
  }) {
    try {
      return await this.link.request<{
        path: string;
        writeExtensions: string[] | null;
        mcpServers: string[];
        commands: boolean;
        commandHosts: string[];
        taskLimits: TaskLimits | null;
      }>(
        "check_workspace",
        input,
      );
    } catch (err) {
      if (err instanceof AgentError) throw new WorkspaceError(err.message, err.status);
      throw err;
    }
  }

  private checkName(raw: string, exceptId?: number): string {
    const name = raw.trim();
    if (!WORKSPACE_NAME_RE.test(name)) throw new WorkspaceError("Use 1 to 40 letters, digits, spaces, dots, dashes or underscores for the name.");
    const other = this.store.workspaces.byName(name);
    if (other && other.id !== exceptId) throw new WorkspaceError("Another workspace already has that name.", 409);
    return name;
  }

  private freeName(base: string): string {
    let name = base.replace(/[^\p{L}\p{N} ._-]/gu, "_").slice(0, 36) || "Workspace";
    for (let i = 2; this.store.workspaces.byName(name); i++) name = `${name.replace(/ \d+$/, "")} ${i}`;
    return name;
  }

  /** Send every workspace to the agent: it works only in what the gateway stores. */
  private push() {
    this.link.workspaces(
      this.store.workspaces.list().map((w) => ({
        id: w.id,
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
      })),
    );
  }

  private changed() {
    for (const fn of this.listeners) fn();
  }
}
