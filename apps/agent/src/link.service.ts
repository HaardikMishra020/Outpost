/**
 * The agent's only connection: a WebSocket it opens to the gateway and keeps
 * open, reconnecting with growing waits. Nothing connects in to this server.
 *
 * Until mutual TLS (step 3), the agent proves who it is with a shared token.
 * Every message from the gateway is validated; requests are answered with a
 * result or an error with a message for the person.
 */
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import { DEFAULT_DELETE_MAX_FILES, deleteTool, type AgentTool } from "@outpost/agent";
import { GatewayToAgent, MAX_LINK_MESSAGE_BYTES, type AgentToGateway } from "@outpost/shared";
import WebSocket from "ws";
import { z } from "zod";
import { AiStatusService } from "./ai-status.service.js";
import { AuditService } from "./audit.service.js";
import { CONFIG, readToken, type AgentConfig } from "./config.js";
import { AgentStore } from "./db/store.js";
import { listFiles, readFile } from "./files.js";
import { SnapshotsService, UndoError } from "./snapshots.service.js";
import { TasksService } from "./tasks.service.js";
import { buildCatalog, type CatalogSource } from "./tool-catalog.js";
import { WorkspaceError, WorkspacesService } from "./workspaces.service.js";

export const AGENT_VERSION = "0.3.0";

const PARTWAY = "The undo failed partway, so some files may already be back. Check the files before trying again.";

/** A refusal that goes back to the gateway with a status. */
class RequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const FilesParams = z.object({ workspaceId: z.number().int().positive(), path: z.string().max(4096) });
const CheckParams = z.object({
  /** Left out when only the file types or MCP servers change. */
  path: z.string().max(4096).optional(),
  writeExtensions: z.array(z.string().max(16)).max(50).nullable(),
  mcpServers: z.array(z.string().max(40)).max(20),
});
const UndoParams = z.object({ changeId: z.string().uuid(), conversationId: z.string().max(64) });

@Injectable()
export class LinkService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Link");
  private ws: WebSocket | null = null;
  private stopping = false;
  private wait = 1_000;
  private retryTimer?: NodeJS.Timeout;
  private connectedOnce = false;

  constructor(
    @Inject(CONFIG) private readonly cfg: AgentConfig,
    private readonly audit: AuditService,
    private readonly workspaces: WorkspacesService,
    private readonly tasks: TasksService,
    private readonly snapshots: SnapshotsService,
    private readonly store: AgentStore,
    private readonly aiStatus: AiStatusService,
  ) {}

  onApplicationBootstrap() {
    this.aiStatus.onChange(() => this.sendStatus());
    this.connect();
  }

  onModuleDestroy() {
    this.stopping = true;
    clearTimeout(this.retryTimer);
    this.tasks.stopAll();
    this.ws?.close(1001, "agent stopping");
  }

  private connect() {
    if (this.stopping) return;
    const token = readToken(this.cfg);
    if (!token) {
      this.logger.warn(`No link token yet (OUTPOST_AGENT_TOKEN, or ${this.cfg.tokenFile} written by the gateway); trying again.`);
      return this.retry();
    }
    const ws = new WebSocket(this.cfg.gatewayLink, { headers: { authorization: `Bearer ${token}` }, maxPayload: MAX_LINK_MESSAGE_BYTES });
    this.ws = ws;
    ws.on("open", () => {
      this.wait = 1_000;
      this.logger.log(`Connected to the gateway at ${this.cfg.gatewayLink}`);
      this.audit.record("link_connected", { gateway: this.cfg.gatewayLink });
      this.connectedOnce = true;
      this.send({
        type: "hello",
        version: AGENT_VERSION,
        firstWorkspace: this.cfg.firstWorkspace ? { name: this.cfg.firstWorkspace.split(/[\\/]/).pop() || "Workspace", path: this.cfg.firstWorkspace } : null,
      });
      this.sendStatus();
    });
    ws.on("message", (data, isBinary) => {
      let parsed: ReturnType<typeof GatewayToAgent.safeParse>;
      try {
        parsed = GatewayToAgent.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return this.logger.warn("a message from the gateway was not JSON");
      }
      if (!parsed.success) return this.logger.warn(`a message from the gateway was not understood: ${parsed.error.issues[0]?.message}`);
      void this.handle(parsed.data).catch((err) => this.logger.warn(`message failed: ${String(err)}`));
    });
    ws.on("unexpected-response", (_req, res) => {
      this.logger.warn(`The gateway refused the link (${res.statusCode}). Check OUTPOST_AGENT_TOKEN on both sides.`);
    });
    ws.on("error", (err) => {
      if (!this.connectedOnce) this.logger.warn(`Gateway not reachable yet (${err.message}).`);
    });
    ws.on("close", () => {
      if (this.ws !== ws) return;
      this.ws = null;
      if (this.tasks.count) this.logger.warn("Lost the gateway; stopping running instructions.");
      this.tasks.stopAll();
      if (this.connectedOnce) this.audit.record("link_lost", {});
      this.retry();
    });
  }

  private retry() {
    if (this.stopping) return;
    clearTimeout(this.retryTimer);
    // Not unref'd: waiting for the gateway is what keeps the agent running.
    this.retryTimer = setTimeout(() => this.connect(), this.wait);
    this.wait = Math.min(this.wait * 2, this.cfg.maxReconnectMs);
  }

  private send(msg: AgentToGateway) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(msg));
  }

  private sendStatus() {
    if (this.aiStatus.status) this.send({ type: "ai_status", status: this.aiStatus.status, keyModels: this.aiStatus.keyModels });
  }

  private async handle(msg: GatewayToAgent) {
    switch (msg.type) {
      case "workspaces":
        this.workspaces.setDefinitions(msg.items);
        break;
      case "request":
        try {
          const result = await this.request(msg.method, msg.params);
          this.send({ type: "response", id: msg.id, ok: true, result });
        } catch (err) {
          const known = err instanceof RequestError || err instanceof WorkspaceError || err instanceof UndoError;
          if (!known) this.logger.warn(`${msg.method} failed: ${String(err)}`);
          const status = err instanceof RequestError || err instanceof WorkspaceError ? err.status : err instanceof UndoError ? 409 : 500;
          this.send({ type: "response", id: msg.id, ok: false, status, message: known ? (err as Error).message : msg.method === "undo" ? PARTWAY : "The server's agent failed to do that." });
        }
        break;
      case "task_start":
        void this.tasks.run(msg, (event) => this.send({ type: "task_event", taskId: msg.taskId, event }));
        break;
      case "task_mode":
        this.tasks.setMode(msg.taskId, msg.mode);
        break;
      case "task_approval":
        this.tasks.answer(msg.taskId, msg.requestId, msg.outcome);
        break;
      case "task_stop":
        this.tasks.stop(msg.taskId);
        break;
    }
  }

  private async request(method: string, params: unknown): Promise<unknown> {
    switch (method) {
      case "info":
        return {
          roots: this.workspaces.roots,
          serverWriteExtensions: this.workspaces.serverWriteExtensions,
          mcpServers: this.workspaces.mcpServers,
          problems: await this.workspaces.problems(),
          suggestions: await this.workspaces.suggestions(),
        };
      case "check_workspace":
        return this.workspaces.check(parse(CheckParams, params));
      case "files_list": {
        const p = parse(FilesParams, params);
        const { guard } = await this.workspaces.guard(p.workspaceId);
        return listFiles(guard, p.path);
      }
      case "files_read": {
        const p = parse(FilesParams, params);
        const { workspace, guard } = await this.workspaces.guard(p.workspaceId);
        const view = await readFile(guard, p.path);
        this.audit.record("file_viewed", { workspace: workspace.name, path: view.path });
        return view;
      }
      case "tool_catalog":
        return this.catalog();
      case "undo":
        return this.undo(parse(UndoParams, params));
      default:
        throw new RequestError(400, "Unknown request.");
    }
  }

  /** Put back the files one change touched; only for the conversation it belongs to. */
  private async undo(p: z.infer<typeof UndoParams>) {
    const change = this.store.changes.get(p.changeId);
    if (!change || change.conversationId !== p.conversationId) throw new RequestError(404, "That change is not part of this conversation, or this server no longer has it.");
    if (change.undoneAt) throw new RequestError(409, "That change was already undone.");
    const { workspace, guard } = await this.workspaces.guard(change.workspaceId);
    await this.snapshots.undo(change, workspace, guard);
    const at = this.store.changes.markUndone(change.id);
    this.audit.record("change_undone", { conversation: p.conversationId, change: change.id, workspace: workspace.name, files: change.files, createdDirs: change.createdDirs });
    return { at, workspace: workspace.name, files: change.files, createdDirs: change.createdDirs };
  }

  /**
   * Every tool the AI can be given, and which workspaces offer it now. Read from each
   * workspace's own tools (starting its MCP servers if idle; they stop again when idle),
   * so it matches what an instruction would get. Archived workspaces are left out.
   */
  private async catalog() {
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
    const problems = await this.workspaces.problems();
    const workspaces = [];
    for (const w of this.workspaces.all().filter((w) => !w.archived)) {
      const tools: AgentTool[] = [];
      let undo = false;
      let problem = problems[w.id] ?? null;
      if (!problem) {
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
      workspaces.push({ id: w.id, name: w.name, mode: w.mode, available: !problem, problem, undo, tools });
    }
    return buildCatalog({ sources, serverTools: Object.fromEntries(servers.map((m) => [m.id, m.tools])), workspaces });
  }
}

function parse<T>(schema: z.ZodType<T>, params: unknown): T {
  const r = schema.safeParse(params);
  if (!r.success) throw new RequestError(400, "Request not understood.");
  return r.data;
}
