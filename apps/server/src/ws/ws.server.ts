/**
 * The browser's only live channel. Checked at the HTTP upgrade, before any
 * WebSocket exists: the path, the Origin (against cross-site WebSocket
 * hijacking) and the login cookie. Every message is validated with zod.
 */
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import { HttpAdapterHost } from "@nestjs/core";
import { ClientMessage, WS_PATH, type ServerMessage } from "@outpost/shared";
import { WebSocketServer, type WebSocket } from "ws";
import { AgentService } from "../agent/agent.service.js";
import { GatewayStatusService } from "../agent/gateway-status.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService, SESSION_COOKIE, readCookie, type Session } from "../auth/auth.service.js";
import { CONFIG, type ServerConfig } from "../config.js";

const MAX_MESSAGE_BYTES = 16 * 1024;
const MAX_MESSAGES_PER_10S = 30;

export type UpgradeVerdict = { ok: true; session: Session } | { ok: false; status: 400 | 401 | 403 | 404; reason: string };

/** Pure check, so it can be tested without a server. */
export function checkUpgrade(
  req: Pick<IncomingMessage, "url" | "headers">,
  allowedOrigins: Set<string>,
  auth: Pick<AuthService, "validate">,
): UpgradeVerdict {
  const pathname = new URL(req.url ?? "/", "http://x").pathname;
  if (pathname !== WS_PATH) return { ok: false, status: 404, reason: "not found" };
  const origin = req.headers.origin;
  if (!origin || !allowedOrigins.has(origin)) return { ok: false, status: 403, reason: `origin not allowed: ${origin ?? "none"}` };
  const session = auth.validate(readCookie(req.headers.cookie, SESSION_COOKIE));
  if (!session) return { ok: false, status: 401, reason: "not logged in" };
  return { ok: true, session };
}

@Injectable()
export class WsServer implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("WebSocket");
  private readonly wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE_BYTES });
  private heartbeat?: NodeJS.Timeout;
  private readonly socketsBySession = new Map<string, Set<WebSocket>>();

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly adapterHost: HttpAdapterHost,
    private readonly auth: AuthService,
    private readonly agent: AgentService,
    private readonly gatewayStatus: GatewayStatusService,
    private readonly audit: AuditService,
  ) {}

  onApplicationBootstrap() {
    const server = this.adapterHost.httpAdapter.getHttpServer();
    server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => this.onUpgrade(req, socket, head));

    // Ping every socket; one that has not answered the previous ping is dead.
    // (Sockets are marked alive in onConnection: with noServer and a handleUpgrade
    // callback, ws never emits "connection", so a listener there would never run.)
    this.heartbeat = setInterval(() => {
      for (const ws of this.wss.clients) {
        if (this.alive.get(ws) === false) {
          this.logger.warn("closing a socket that stopped answering pings");
          ws.terminate();
        } else {
          this.alive.set(ws, false);
          ws.ping();
        }
      }
    }, this.cfg.wsHeartbeatMs);
    this.heartbeat.unref();
  }

  private readonly alive = new WeakMap<WebSocket, boolean>();

  onModuleDestroy() {
    clearInterval(this.heartbeat);
    for (const ws of this.wss.clients) ws.close(1001, "server stopping");
    this.wss.close();
  }

  private onUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer) {
    const verdict = checkUpgrade(req, this.cfg.allowedOrigins, this.auth);
    if (!verdict.ok) {
      if (verdict.status !== 404) {
        this.audit.record("ws_refused", { reason: verdict.reason, ip: req.socket.remoteAddress });
      }
      socket.write(`HTTP/1.1 ${verdict.status} ${verdict.reason.split(":")[0]}\r\nConnection: close\r\n\r\n`);
      socket.destroy();
      return;
    }
    this.wss.handleUpgrade(req, socket, head, (ws) => this.onConnection(ws, verdict.session));
  }

  private onConnection(ws: WebSocket, session: Session) {
    this.alive.set(ws, true);
    ws.on("pong", () => this.alive.set(ws, true));

    const conv = this.agent.conversationFor(session.token, session.user);
    const sink = { send: (msg: ServerMessage) => ws.readyState === ws.OPEN && ws.send(JSON.stringify(msg)) };
    conv.attach(sink);
    const mine = this.socketsBySession.get(session.token) ?? new Set<WebSocket>();
    mine.add(ws);
    this.socketsBySession.set(session.token, mine);
    sink.send({ type: "hello", user: session.user, root: this.agent.displayRoot(), model: this.cfg.model, gateway: this.gatewayStatus.status });
    conv.replay(sink);
    sink.send({ type: "busy", busy: conv.busy });

    const times: number[] = [];
    ws.on("message", (data, isBinary) => {
      // Session may have expired or been logged out since the socket opened.
      if (!this.auth.validate(session.token)) return ws.close(4401, "session ended");

      const t = Date.now();
      times.push(t);
      while (times.length && times[0]! < t - 10_000) times.shift();
      if (times.length > MAX_MESSAGES_PER_10S) return ws.close(4429, "too many messages");

      let parsed: ReturnType<typeof ClientMessage.safeParse>;
      try {
        parsed = ClientMessage.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return sink.send({ type: "error", message: "Message was not JSON." });
      }
      if (!parsed.success) return sink.send({ type: "error", message: "Message not understood." });

      const msg = parsed.data;
      switch (msg.type) {
        case "instruction":
          void this.agent.run(conv, msg.text);
          break;
        case "approval":
          if (!conv.answer(msg.id, msg.approved)) sink.send({ type: "error", message: "That approval is no longer open." });
          break;
        case "stop":
          this.audit.record("stop", { user: conv.user });
          conv.stop();
          break;
        case "reset":
          this.agent.reset(conv);
          break;
      }
    });
    ws.on("close", () => {
      conv.detach(sink);
      mine.delete(ws);
    });
    ws.on("error", (err) => this.logger.warn(`socket error: ${err.message}`));
  }

  /** Logout: close every socket of the session and end its conversation. */
  closeSession(token: string) {
    for (const ws of this.socketsBySession.get(token) ?? []) ws.close(4401, "logged out");
    this.socketsBySession.delete(token);
    this.agent.endConversation(token);
  }
}
