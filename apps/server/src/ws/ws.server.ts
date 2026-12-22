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
import type { Conversation, Sink } from "../agent/conversation.js";
import { ConversationsService } from "../agent/conversations.service.js";
import { modelChoice } from "../agent/models.js";
import { Store } from "../db/store.js";
import { GatewayStatusService } from "../agent/gateway-status.service.js";
import { AuditService } from "../audit/audit.service.js";
import { AuthService, SESSION_COOKIE, readCookie, type Session } from "../auth/auth.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { SnapshotsService, UndoError } from "../snapshots/snapshots.service.js";
import { WorkspaceError, WorkspacesService } from "../workspaces/workspaces.service.js";

const MAX_MESSAGE_BYTES = 16 * 1024;
const MAX_MESSAGES_PER_10S = 30;

/** One browser tab: its socket, its login and the conversation it shows. */
type Tab = { ws: WebSocket; session: Session; current: Conversation | null; sink: Sink; creating: boolean };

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
  private readonly tabsBySession = new Map<string, Set<Tab>>();
  private readonly tabsByUser = new Map<number, Set<Tab>>();

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly adapterHost: HttpAdapterHost,
    private readonly auth: AuthService,
    private readonly agent: AgentService,
    private readonly conversations: ConversationsService,
    private readonly gatewayStatus: GatewayStatusService,
    private readonly audit: AuditService,
    private readonly store: Store,
    private readonly workspaces: WorkspacesService,
    private readonly snapshots: SnapshotsService,
  ) {}

  onApplicationBootstrap() {
    const server = this.adapterHost.httpAdapter.getHttpServer();
    server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => this.onUpgrade(req, socket, head));

    // Keep every tab of a user up to date: the conversation list, and the gateway state.
    this.conversations.onListChanged((userId) => {
      const tabs = this.tabsByUser.get(userId);
      if (!tabs?.size) return;
      const msg = JSON.stringify({ type: "conversation_list", items: this.conversations.list(userId) } satisfies ServerMessage);
      for (const t of tabs) if (t.ws.readyState === t.ws.OPEN) t.ws.send(msg);
    });
    this.workspaces.onChange(() => {
      void this.workspaces.infos().then((items) => {
        const msg = JSON.stringify({ type: "workspaces", items } satisfies ServerMessage);
        for (const ws of this.wss.clients) if (ws.readyState === ws.OPEN) ws.send(msg);
      });
    });
    this.gatewayStatus.onChange((status) => {
      const msg = JSON.stringify({ type: "gateway", status } satisfies ServerMessage);
      for (const ws of this.wss.clients) if (ws.readyState === ws.OPEN) ws.send(msg);
    });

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

    const tab: Tab = { ws, session, current: null, sink: null as unknown as Sink, creating: false };
    const send = (msg: ServerMessage) => ws.readyState === ws.OPEN && ws.send(JSON.stringify(msg));
    tab.sink = {
      send,
      dropped: () => {
        tab.current = null;
        send({ type: "conversation", conversation: null });
        send({ type: "busy", busy: false });
      },
    };
    this.track(tab);

    void this.workspaces.infos().then((workspaces) => {
      send({
        type: "hello",
        user: session.user,
        role: session.role,
        workspaces,
        models: this.models(),
        gateway: this.gatewayStatus.status,
      });
      send({ type: "conversation_list", items: this.conversations.list(session.userId) });
    });

    const times: number[] = [];
    ws.on("message", (data, isBinary) => {
      // Session may have expired, been logged out, or the user disabled since the socket opened.
      if (!this.auth.validate(session.token)) return ws.close(4401, "session ended");

      const t = Date.now();
      times.push(t);
      while (times.length && times[0]! < t - 10_000) times.shift();
      if (times.length > MAX_MESSAGES_PER_10S) return ws.close(4429, "too many messages");

      let parsed: ReturnType<typeof ClientMessage.safeParse>;
      try {
        parsed = ClientMessage.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return send({ type: "error", message: "Message was not JSON." });
      }
      if (!parsed.success) return send({ type: "error", message: "Message not understood." });
      void this.handle(tab, parsed.data).catch((err) => {
        this.logger.warn(`message failed: ${String(err)}`);
        send({ type: "error", message: "Something went wrong on the server." });
      });
    });
    ws.on("close", () => {
      this.leave(tab);
      this.untrack(tab);
    });
    ws.on("error", (err) => this.logger.warn(`socket error: ${err.message}`));
  }

  private async handle(tab: Tab, msg: ClientMessage) {
    const { session, sink } = tab;
    const conv = tab.current;
    switch (msg.type) {
      case "instruction": {
        let target = conv;
        if (!target) {
          if (tab.creating) {
            sink.send({ type: "error", message: "Outpost is still starting that conversation." });
            break;
          }
          tab.creating = true;
          try {
            const workspace = await this.workspaces.pickForNew(msg.workspace);
            if (!workspace) {
              sink.send({
                type: "error",
                message:
                  msg.workspace === undefined
                    ? "There is no workspace to work in yet. An admin can add one on the admin page."
                    : "That workspace can't be used now. Pick another one.",
              });
              break;
            }
            const choice = this.models();
            const model = msg.model && choice.allowed.includes(msg.model) ? msg.model : choice.default;
            const mode = this.conversations.newMode(workspace.maxMode, msg.mode, msg.minutes);
            if ("error" in mode) {
              sink.send({ type: "error", message: mode.error });
              break;
            }
            target = this.conversations.create(session.userId, workspace.id, model, mode);
            this.audit.record("conversation_created", {
              user: session.user,
              conversation: target.id,
              workspace: workspace.name,
              model,
              mode: mode.mode,
              autoUntil: mode.autoUntil,
            });
            if (tab.ws.readyState !== tab.ws.OPEN) break;
            this.show(tab, target);
          } finally {
            tab.creating = false;
          }
        }
        void this.agent.run(target, session.user, msg.text);
        break;
      }
      case "open": {
        const next = this.conversations.open(msg.id, session.userId);
        if (!next) {
          sink.send({ type: "error", message: "That conversation does not exist any more." });
          this.leave(tab);
          sink.send({ type: "conversation", conversation: null });
          sink.send({ type: "busy", busy: false });
          break;
        }
        this.show(tab, next);
        break;
      }
      case "new":
        this.leave(tab);
        sink.send({ type: "conversation", conversation: null });
        sink.send({ type: "busy", busy: false });
        break;
      case "set_model": {
        if (!conv) break; // a new conversation takes the model with its first instruction
        if (!this.models().allowed.includes(msg.model)) {
          sink.send({ type: "error", message: `The model "${msg.model}" is not allowed.` });
          break;
        }
        if (conv.meta.model !== msg.model) {
          this.audit.record("model_changed", { user: session.user, conversation: conv.id, from: conv.meta.model, to: msg.model });
          this.conversations.setModel(conv, msg.model);
        }
        break;
      }
      case "set_mode": {
        if (!conv) break; // a new conversation takes the mode with its first instruction
        const max = this.store.workspaces.byId(conv.meta.workspaceId)?.maxMode ?? "ask";
        const error = this.conversations.setMode(conv, max, msg.mode, msg.minutes, session.user);
        if (error) sink.send({ type: "error", message: error });
        break;
      }
      case "approval":
        if (!conv?.answer(msg.id, msg.approved)) sink.send({ type: "error", message: "That approval is no longer open." });
        break;
      case "undo":
        if (conv) await this.undo(tab, conv, msg.id);
        break;
      case "stop":
        if (!conv) break;
        this.audit.record("stop", { user: session.user, conversation: conv.id });
        conv.stop();
        break;
    }
  }

  /** Undo one approved change of the conversation this tab shows. */
  private async undo(tab: Tab, conv: Conversation, id: string) {
    const { session, sink } = tab;
    const change = this.store.changes.get(id);
    if (!change || change.conversationId !== conv.id) return sink.send({ type: "error", message: "That change is not part of this conversation." });
    if (change.undoneAt) return sink.send({ type: "error", message: "That change was already undone." });
    if (conv.busy) return sink.send({ type: "error", message: "Wait until Outpost has finished, then undo." });

    conv.busy = true;
    conv.broadcast({ type: "busy", busy: true });
    const base = { user: session.user, conversation: conv.id, change: change.id };
    try {
      const { workspace, guard } = await this.workspaces.guard(change.workspaceId);
      await this.snapshots.undo(change, workspace, guard);
      const at = this.store.changes.markUndone(change.id);
      this.audit.record("change_undone", { ...base, workspace: workspace.name, files: change.files, createdDirs: change.createdDirs });
      conv.broadcast({ type: "change_undone", id: change.id, at });
    } catch (err) {
      const known = err instanceof UndoError || err instanceof WorkspaceError;
      if (!known) this.logger.warn(`undo failed: ${String(err)}`);
      this.audit.record("undo_refused", { ...base, reason: known ? err.message : String(err) });
      sink.send({
        type: "error",
        message: known ? err.message : "The undo failed partway, so some files may already be back. Check the files before trying again.",
      });
    } finally {
      conv.busy = false;
      conv.broadcast({ type: "busy", busy: false });
    }
  }

  /** Show a conversation in this tab: its summary, its whole timeline, then whether it is busy. */
  private show(tab: Tab, conv: Conversation) {
    if (tab.current !== conv) this.leave(tab);
    tab.current = conv;
    conv.attach(tab.sink);
    tab.sink.send({ type: "conversation", conversation: conv.summary() });
    conv.replay(tab.sink);
    tab.sink.send({ type: "busy", busy: conv.busy });
  }

  private leave(tab: Tab) {
    const conv = tab.current;
    if (!conv) return;
    tab.current = null;
    conv.detach(tab.sink);
    this.conversations.release(conv);
  }

  private models() {
    return modelChoice(this.store.settings, this.gatewayStatus.keyModels);
  }

  private track(tab: Tab) {
    const bySession = this.tabsBySession.get(tab.session.token) ?? new Set<Tab>();
    bySession.add(tab);
    this.tabsBySession.set(tab.session.token, bySession);
    const byUser = this.tabsByUser.get(tab.session.userId) ?? new Set<Tab>();
    byUser.add(tab);
    this.tabsByUser.set(tab.session.userId, byUser);
  }

  private untrack(tab: Tab) {
    this.tabsBySession.get(tab.session.token)?.delete(tab);
    this.tabsByUser.get(tab.session.userId)?.delete(tab);
  }

  /** Logout or a disabled user: close every socket of the session. */
  closeSession(token: string) {
    for (const tab of this.tabsBySession.get(token) ?? []) tab.ws.close(4401, "logged out");
    this.tabsBySession.delete(token);
  }
}
