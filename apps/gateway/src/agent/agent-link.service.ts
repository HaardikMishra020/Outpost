/**
 * Where the server's agent connects in. The gateway never dials the agent:
 * the agent opens one WebSocket to this listener (its own port, local only by
 * default) and the gateway uses it to start tasks, pass on approvals and ask
 * for information. It cannot send a command: only the fixed messages in
 * @outpost/shared's link protocol exist.
 *
 * Until mutual TLS (step 3), the agent proves itself with a shared token.
 * One agent for now; a newer connection replaces the older one.
 */
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import {
  AGENT_LINK_PATH,
  AgentToGateway,
  MAX_LINK_MESSAGE_BYTES,
  type GatewayStatus,
  type GatewayToAgent,
  type ModelName,
  type RequestMethod,
  type TaskEvent,
} from "@outpost/shared";
import { WebSocketServer, type WebSocket } from "ws";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";

type Hello = Extract<AgentToGateway, { type: "hello" }>;
type TaskStart = Omit<Extract<GatewayToAgent, { type: "task_start" }>, "type">;

/** The agent refused a request or could not be reached; status is HTTP-like. */
export class AgentError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export const NOT_CONNECTED = "The server's agent is not connected.";

const NO_USAGE = { input: 0, output: 0, cached: 0 };

@Injectable()
export class AgentLinkService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Agent link");
  private http?: http.Server;
  private wss?: WebSocketServer;
  private agent: WebSocket | null = null;
  private heartbeat?: NodeJS.Timeout;
  private token = "";
  private stopping = false;
  private readonly pending = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private readonly tasks = new Map<string, (e: TaskEvent) => void>();
  private readonly helloListeners = new Set<(h: Hello) => void | Promise<void>>();
  private readonly changeListeners = new Set<() => void>();
  hello: Hello | null = null;
  /** The AI gateway as the agent sees it (it holds the key). */
  aiStatus: GatewayStatus | null = null;
  keyModels: ModelName[] | null = null;

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
  ) {}

  get connected() {
    return this.agent !== null && this.hello !== null;
  }

  /** What the browser shows about the AI: the agent's view, or "not connected". */
  get status(): GatewayStatus {
    if (this.connected && this.aiStatus) return this.aiStatus;
    return { ok: false, usable: false, reason: this.connected ? "Checking the AI gateway..." : NOT_CONNECTED, checkedAt: new Date().toISOString() };
  }

  /** Each time an agent connects (after its hello). */
  onHello(fn: (h: Hello) => void | Promise<void>) {
    this.helloListeners.add(fn);
  }

  /** Connected, disconnected, or the AI's status changed. */
  onChange(fn: () => void) {
    this.changeListeners.add(fn);
  }

  async onApplicationBootstrap() {
    this.token = this.cfg.agentToken ?? this.tokenFromFile();
    this.wss = new WebSocketServer({ noServer: true, maxPayload: MAX_LINK_MESSAGE_BYTES });
    this.http = http.createServer((_req, res) => {
      res.writeHead(404).end();
    });
    this.http.on("upgrade", (req, socket, head) => {
      const url = new URL(req.url ?? "/", "http://link");
      const given = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "";
      if (url.pathname !== AGENT_LINK_PATH || !sameSecret(given, this.token)) {
        this.audit.record("agent_refused", { from: req.socket.remoteAddress, reason: url.pathname !== AGENT_LINK_PATH ? "path" : "token" });
        socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        return;
      }
      this.wss!.handleUpgrade(req, socket, head, (ws) => this.accept(ws, req.socket.remoteAddress ?? "?"));
    });
    await new Promise<void>((resolve, reject) => {
      this.http!.once("error", reject);
      this.http!.listen(this.cfg.agentPort, this.cfg.agentHost, () => resolve());
    });
    this.logger.log(`Waiting for the agent on ws://${this.cfg.agentHost}:${this.cfg.agentPort}${AGENT_LINK_PATH}`);

    // A dead link (sleep, cable, crash) shows up as a missed ping.
    const alive = new WeakSet<WebSocket>();
    this.heartbeat = setInterval(() => {
      const ws = this.agent;
      if (!ws) return;
      if (!alive.has(ws) && (ws as WebSocket & { pinged?: boolean }).pinged) {
        this.logger.warn("The agent stopped answering pings; closing the link.");
        ws.terminate();
        return;
      }
      alive.delete(ws);
      (ws as WebSocket & { pinged?: boolean }).pinged = true;
      ws.once("pong", () => alive.add(ws));
      ws.ping();
    }, this.cfg.wsHeartbeatMs);
    this.heartbeat.unref();
  }

  async onModuleDestroy() {
    // Conversations record the shutdown themselves; running ones are not reported as "lost".
    this.stopping = true;
    clearInterval(this.heartbeat);
    this.agent?.close(1001, "gateway stopping");
    this.wss?.close();
    await new Promise((r) => (this.http ? this.http.close(r) : r(undefined)));
  }

  /** The secret an agent on this machine reads. Created once, readable by this user only. */
  private tokenFromFile(): string {
    try {
      const t = fs.readFileSync(this.cfg.tokenFile, "utf8").trim();
      if (t.length >= 32) return t;
    } catch {
      // not there yet
    }
    const t = randomBytes(32).toString("base64url");
    fs.mkdirSync(path.dirname(this.cfg.tokenFile), { recursive: true });
    fs.writeFileSync(this.cfg.tokenFile, t + "\n", { mode: 0o600 });
    this.logger.log(`Created the agent link token in ${this.cfg.tokenFile}`);
    return t;
  }

  private accept(ws: WebSocket, from: string) {
    if (this.agent) {
      this.logger.warn("A new agent connection replaces the old one.");
      this.agent.close(4409, "replaced by a newer connection");
    }
    this.agent = ws;
    this.hello = null;
    ws.on("message", (data, isBinary) => {
      let parsed: ReturnType<typeof AgentToGateway.safeParse>;
      try {
        parsed = AgentToGateway.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return this.logger.warn("a message from the agent was not JSON");
      }
      if (!parsed.success) return this.logger.warn(`a message from the agent was not understood: ${parsed.error.issues[0]?.message}`);
      if (this.agent !== ws) return;
      this.handle(parsed.data, from);
    });
    ws.on("close", () => {
      if (this.agent !== ws) return;
      const wasConnected = this.hello !== null;
      this.agent = null;
      this.hello = null;
      this.aiStatus = null;
      for (const [id, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(new AgentError(503, NOT_CONNECTED));
        this.pending.delete(id);
      }
      // Running instructions can't go on without the agent: close them now, saved like any other end.
      const running = this.stopping ? [] : [...this.tasks.values()];
      this.tasks.clear();
      for (const report of running) {
        report({ kind: "done", status: "stopped", text: "Lost the connection to the server's agent, so the instruction stopped. Changes made so far stay (and can be undone once it is back).", usage: NO_USAGE });
      }
      if (wasConnected) {
        this.logger.warn("The agent disconnected.");
        this.audit.record("agent_disconnected", { from });
      }
      this.changed();
    });
  }

  private handle(msg: AgentToGateway, from: string) {
    switch (msg.type) {
      case "hello":
        this.hello = msg;
        this.audit.record("agent_connected", { from, version: msg.version });
        void (async () => {
          for (const fn of this.helloListeners) await Promise.resolve(fn(msg)).catch((err) => this.logger.warn(`after hello: ${String(err)}`));
          this.logger.log(`Agent connected (version ${msg.version}).`);
          this.changed();
        })();
        break;
      case "ai_status":
        this.aiStatus = msg.status;
        this.keyModels = msg.keyModels;
        this.changed();
        break;
      case "response": {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.ok) p.resolve(msg.result);
        else p.reject(new AgentError(msg.status ?? 500, msg.message ?? "The server's agent refused."));
        break;
      }
      case "task_event": {
        const report = this.tasks.get(msg.taskId);
        if (!report) return;
        if (msg.event.kind === "done") this.tasks.delete(msg.taskId);
        report(msg.event);
        break;
      }
    }
  }

  private changed() {
    for (const fn of this.changeListeners) fn();
  }

  private send(msg: GatewayToAgent): boolean {
    if (!this.agent || this.agent.readyState !== this.agent.OPEN) return false;
    this.agent.send(JSON.stringify(msg));
    return true;
  }

  /** Ask the agent; rejects with an AgentError (503 when it is not connected or does not answer). */
  request<T>(method: RequestMethod, params: unknown = {}): Promise<T> {
    if (!this.connected) return Promise.reject(new AgentError(503, NOT_CONNECTED));
    const id = randomUUID();
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new AgentError(504, "The server's agent did not answer in time."));
      }, this.cfg.agentRequestMs);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      this.send({ type: "request", id, method, params });
    });
  }

  workspaces(items: Extract<GatewayToAgent, { type: "workspaces" }>["items"]) {
    this.send({ type: "workspaces", items });
  }

  /** Start one instruction on the agent. Every event, ending with done, goes to report. False if not connected. */
  startTask(task: TaskStart, report: (e: TaskEvent) => void): boolean {
    if (!this.connected) return false;
    this.tasks.set(task.taskId, report);
    if (!this.send({ type: "task_start", ...task })) {
      this.tasks.delete(task.taskId);
      return false;
    }
    return true;
  }

  taskMode(taskId: string, mode: Extract<GatewayToAgent, { type: "task_mode" }>["mode"]) {
    if (this.tasks.has(taskId)) this.send({ type: "task_mode", taskId, mode });
  }

  taskApproval(taskId: string, requestId: string, outcome: Extract<GatewayToAgent, { type: "task_approval" }>["outcome"]) {
    if (this.tasks.has(taskId)) this.send({ type: "task_approval", taskId, requestId, outcome });
  }

  taskStop(taskId: string) {
    if (this.tasks.has(taskId)) this.send({ type: "task_stop", taskId });
  }
}

function sameSecret(a: string, b: string) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
