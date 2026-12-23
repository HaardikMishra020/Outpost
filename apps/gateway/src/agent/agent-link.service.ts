/**
 * Where the server's agent connects in. The gateway never dials the agent:
 * the agent opens one WebSocket to this listener (its own port, local only by
 * default) and the gateway uses it to start tasks, pass on approvals and ask
 * for information. It cannot send a command: only the fixed messages in
 * @outpost/shared's link protocol exist.
 *
 * Mutual TLS (1.3 only): the gateway shows a certificate from its private CA,
 * and the agent must show one the gateway issued to it and has not revoked.
 * On the same port, POST /enrol turns a one-time code into that certificate.
 *
 * Messages are numbered and acknowledged (LinkPeer). If the link drops, the
 * session waits a short while: an agent that comes back gets what it missed
 * and its instructions go on. After that, running instructions stop.
 *
 * One server for now; a newer connection from it replaces the older one.
 */
import { createVerify, randomUUID, type KeyObject } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import type { TLSSocket } from "node:tls";
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import {
  AGENT_ENROL_PATH,
  AGENT_LINK_PATH,
  AgentFrame,
  EnrolRequest,
  LinkPeer,
  MAX_LINK_MESSAGE_BYTES,
  encodeEnrolment,
  enrolProofText,
  renewProofText,
  type AgentHello,
  type AgentToGateway,
  type EnrolResponse,
  type GatewayFrame,
  type GatewayStatus,
  type GatewayToAgent,
  type ModelName,
  type RequestMethod,
  type TaskEvent,
} from "@outpost/shared";
import { agentCertSerial, sealAsGateway, sealTarget, type SealedSocket } from "@outpost/shared/seal";
import { HttpAdapterHost } from "@nestjs/core";
import { BlockList, isIP } from "node:net";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket } from "ws";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import type { AgentRecord } from "../db/agents.js";
import { Store } from "../db/store.js";
import { AiService } from "./ai.service.js";
import { CaService, writePrivate } from "../link/ca.service.js";
import { p256PublicKey } from "../link/x509.js";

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
/** The agent must say hello this soon after connecting. */
const HELLO_MS = 10_000;
/** Messages from the agent: a burst of this many, refilled at this rate per second. */
const RATE_BURST = 500;
const RATE_PER_S = 200;
/** Enrolment attempts per address per 15 minutes. */
const ENROL_ATTEMPTS = 10;
/** Requests waiting on the agent at once. */
const MAX_PENDING = 64;

/** The agent's socket: a mutual-TLS WebSocket (tls mode) or the sealed layer over a plain one (sealed mode). */
type LinkSocket = WebSocket | SealedSocket;

type Session = {
  id: string;
  agent: AgentRecord;
  peer: LinkPeer<GatewayToAgent>;
  ws: LinkSocket | null;
  hello: AgentHello;
  grace?: NodeJS.Timeout;
};

/** What the admin page shows about a server. */
export type AgentView = Omit<AgentRecord, "certSerial"> & { connected: boolean; version: string | null };

@Injectable()
export class AgentLinkService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Agent link");
  private server?: https.Server;
  private wss?: WebSocketServer;
  private heartbeat?: NodeJS.Timeout;
  private certTimer?: NodeJS.Timeout;
  private certNotAfter = new Date(0);
  private stopping = false;
  private session: Session | null = null;
  private readonly pending = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private readonly tasks = new Map<string, (e: TaskEvent) => void>();
  private readonly enrolTries = new Map<string, number[]>();
  private readonly helloListeners = new Set<(h: AgentHello) => void | Promise<void>>();
  private readonly changeListeners = new Set<() => void>();
  /** Running tasks as they were started: an AI call is made only for one of these, with its model. */
  private readonly taskInfo = new Map<string, TaskStart>();

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
    private readonly store: Store,
    private readonly ca: CaService,
    private readonly ai: AiService,
    private readonly adapterHost: HttpAdapterHost,
  ) {
    ai.onChange(() => this.changed());
    for (const p of cfg.trustedProxies) {
      const [addr, bits] = p.split("/");
      const family = isIP(addr ?? "") === 6 ? "ipv6" : "ipv4";
      if (!isIP(addr ?? "")) continue;
      if (bits) this.proxies.addSubnet(addr!, Number(bits), family);
      else this.proxies.addAddress(addr!, family);
    }
  }

  private readonly proxies = new BlockList();

  /** Who connected: the socket's address, or behind a trusted proxy (OUTPOST_TRUST_PROXY) the client it names. */
  private clientAddress(req: import("node:http").IncomingMessage): string {
    const direct = (req.socket.remoteAddress ?? "?").replace(/^::ffff:/, "");
    if (!this.cfg.trustProxy || !isIP(direct) || !this.proxies.check(direct, isIP(direct) === 6 ? "ipv6" : "ipv4")) return direct;
    const forwarded = String(req.headers["x-forwarded-for"] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    return forwarded.at(-1) ?? direct;
  }

  /** Models the AI key may use (from this gateway's own check of the AI gateway). */
  get keyModels(): ModelName[] | null {
    return this.ai.keyModels;
  }

  /** Connected and greeted: instructions and requests can go out. */
  get connected() {
    return this.session?.ws != null;
  }

  get hello(): AgentHello | null {
    return this.session?.hello ?? null;
  }

  /** What the browser shows: work needs both the server's agent and the AI (called from here, with this gateway's key). */
  get status(): GatewayStatus {
    if (!this.connected) return { ok: false, usable: false, reason: NOT_CONNECTED, checkedAt: new Date().toISOString() };
    return this.ai.status ?? { ok: false, usable: false, reason: "Checking the AI gateway...", checkedAt: new Date().toISOString() };
  }

  /** Each time an agent starts a new session (not when it resumes one). */
  onHello(fn: (h: AgentHello) => void | Promise<void>) {
    this.helloListeners.add(fn);
  }

  /** Connected, disconnected, or the AI's status changed. */
  onChange(fn: () => void) {
    this.changeListeners.add(fn);
  }

  async onApplicationBootstrap() {
    if (this.cfg.linkMode === "sealed") this.listenSealed();
    else await this.listenTls();
    this.startHeartbeat();
    this.writeLocalEnrolment();
  }

  /** Sealed: agents come to /agent on the main port (through any HTTPS proxy) and are checked inside the WebSocket. */
  private listenSealed() {
    this.wss = new WebSocketServer({ noServer: true, maxPayload: MAX_LINK_MESSAGE_BYTES });
    const server = this.adapterHost.httpAdapter.getHttpServer() as import("node:http").Server;
    server.on("upgrade", (req: import("node:http").IncomingMessage, socket: Duplex, head: Buffer) => {
      if (new URL(req.url ?? "/", "http://link").pathname !== AGENT_LINK_PATH) return;
      const from = this.clientAddress(req);
      this.wss!.handleUpgrade(req, socket, head, (raw) => void this.acceptSealed(raw, from));
    });
    this.logger.log(`Waiting for the agent at ${this.cfg.agentUrl} (sealed link, on the main port)`);
  }

  private async acceptSealed(raw: WebSocket, from: string) {
    const refuse = (reason: string, code = 4401) => {
      this.audit.record("agent_refused", { from, reason });
      raw.close(code, reason.slice(0, 100));
    };
    let seal: Awaited<ReturnType<typeof sealAsGateway>>;
    try {
      const id = this.ca.serverIdentity();
      seal = await sealAsGateway(raw, { target: sealTarget(this.cfg.agentUrl), chain: id.cert, key: id.key });
    } catch (err) {
      return refuse(`handshake: ${err instanceof Error ? err.message : String(err)}`, 4400);
    }

    if (seal.auth.t === "enrol") {
      const { status, body } = await this.enrolWith(from, seal.auth);
      seal.answer(status === 200 ? { t: "enrolled", ...(body as EnrolResponse) } : { t: "refused", status, message: (body as { message: string }).message });
      raw.close(1000, "enrolment done");
      return;
    }

    const serial = seal.agentCert ? agentCertSerial(seal.agentCert, this.ca.caPem) : null;
    const agent = serial ? this.store.agents.bySerial(serial) : null;
    if (!serial || !agent) {
      const reason = serial ? "certificate revoked or unknown" : "certificate not from this gateway";
      seal.answer({ t: "refused", status: 401, message: reason });
      return refuse(reason);
    }
    seal.answer({ t: "ok" });
    this.accept(seal.socket(), agent, serial, from);
  }

  /** tls: our own port, mutual TLS checked by Node's TLS. */
  private async listenTls() {
    const tlsOptions = () => {
      const id = this.ca.serverIdentity();
      this.certNotAfter = id.notAfter;
      return { key: id.key, cert: id.cert, ca: [this.ca.caPem] };
    };
    this.server = https.createServer({
      ...tlsOptions(),
      // Asked for, but checked per path: /enrol is reached without one, the link never is.
      requestCert: true,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
    });
    this.server.on("request", (req, res) => void this.onRequest(req, res));
    this.wss = new WebSocketServer({ noServer: true, maxPayload: MAX_LINK_MESSAGE_BYTES });
    this.server.on("upgrade", (req, socket, head) => {
      const verdict = this.checkAgent(req.url, req.socket as TLSSocket);
      if (!verdict.ok) {
        this.audit.record("agent_refused", { from: req.socket.remoteAddress, reason: verdict.reason });
        socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        return;
      }
      this.wss!.handleUpgrade(req, socket, head, (ws) => this.accept(ws, verdict.agent, verdict.serial, req.socket.remoteAddress ?? "?"));
    });
    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.cfg.agentPort, this.cfg.agentHost, () => resolve());
    });
    this.logger.log(`Waiting for the agent on wss://${this.cfg.agentHost}:${this.cfg.agentPort}${AGENT_LINK_PATH} (mutual TLS)`);

    // The listener's own certificate is renewed while running.
    this.certTimer = setInterval(() => {
      if (this.certNotAfter.getTime() - Date.now() < 31 * 24 * 3600_000) this.server?.setSecureContext(tlsOptions());
    }, 6 * 3600_000);
    this.certTimer.unref();
  }

  private startHeartbeat() {
    // A dead link (sleep, cable, crash) shows up as a missed ping.
    let answered = true;
    this.heartbeat = setInterval(() => {
      const ws = this.session?.ws;
      if (!ws) return;
      if (!answered) {
        this.logger.warn("The agent stopped answering pings; dropping the link.");
        ws.terminate();
        answered = true;
        return;
      }
      answered = false;
      ws.once("pong", () => (answered = true));
      ws.ping();
    }, this.cfg.linkHeartbeatMs);
    this.heartbeat.unref();
  }

  async onModuleDestroy() {
    // Conversations record the shutdown themselves; running ones are not reported as "lost".
    this.stopping = true;
    clearInterval(this.heartbeat);
    clearInterval(this.certTimer);
    clearTimeout(this.session?.grace);
    this.session?.ws?.close(1001, "gateway stopping");
    this.wss?.close();
    await new Promise((r) => (this.server ? this.server.close(r) : r(undefined)));
  }

  // ---------- who may connect ----------

  /** The path, a certificate from our CA (checked by TLS), and an agent that holds it and is not revoked. */
  private checkAgent(url: string | undefined, socket: TLSSocket): { ok: true; agent: AgentRecord; serial: string } | { ok: false; reason: string } {
    if (new URL(url ?? "/", "https://link").pathname !== AGENT_LINK_PATH) return { ok: false, reason: "path" };
    if (!socket.authorized) return { ok: false, reason: socket.getPeerCertificate()?.serialNumber ? "certificate not from this gateway" : "no certificate" };
    const serial = socket.getPeerCertificate().serialNumber?.toUpperCase();
    const agent = serial ? this.store.agents.bySerial(serial) : null;
    if (!agent || !serial) return { ok: false, reason: "certificate revoked or unknown" };
    return { ok: true, agent, serial };
  }

  /** On a machine where agents can only connect locally and none is enrolled: a code a local agent finds by itself. */
  private writeLocalEnrolment() {
    const loopback = ["127.0.0.1", "::1", "localhost"];
    // Sealed: the link is on the main port, so "local only" means that port and the agent address are this machine.
    const local = this.cfg.linkMode === "sealed" ? loopback.includes(this.cfg.host) && loopback.includes(this.cfg.agentHostname) : loopback.includes(this.cfg.agentHost);
    if (!local || this.store.agents.activeCount() > 0) {
      fs.rmSync(this.cfg.localEnrolFile, { force: true });
      return;
    }
    const { code } = this.createEnrolment("This computer");
    fs.mkdirSync(path.dirname(this.cfg.localEnrolFile), { recursive: true });
    writePrivate(this.cfg.localEnrolFile, code + "\n");
    this.logger.log(`No server enrolled yet: wrote a one-time code for a local agent to ${this.cfg.localEnrolFile}`);
  }

  // ---------- enrolment ----------

  /** A one-time code for a new server, as the admin page shows it. */
  createEnrolment(name: string): { agentId: string; code: string } {
    this.store.agents.dropExpiredPending();
    const { agent, code } = this.store.agents.createPending(name, this.cfg.enrolMinutes);
    this.audit.record("agent_enrolment_created", { agent: agent.id, name });
    return { agentId: agent.id, code: encodeEnrolment({ url: this.cfg.agentUrl, code, ca: this.ca.fingerprint, mode: this.cfg.linkMode }) };
  }

  private async onRequest(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) {
    const reply = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(body));
    };
    if (req.method !== "POST" || new URL(req.url ?? "/", "https://link").pathname !== AGENT_ENROL_PATH) return reply(404, { message: "Not found." });
    const from = req.socket.remoteAddress ?? "?";
    if (this.tooManyTries(from)) return reply(429, { message: "Too many attempts. Wait a while." });

    let body = "";
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 8_192) return reply(413, { message: "Too large." });
    }
    let parsed: ReturnType<typeof EnrolRequest.safeParse>;
    try {
      parsed = EnrolRequest.safeParse(JSON.parse(body));
    } catch {
      return reply(400, { message: "Not understood." });
    }
    if (!parsed.success) return reply(400, { message: "Not understood." });
    const { status, body: answer } = await this.enrolWith(from, parsed.data, false);
    reply(status, answer);
  }

  /** Enrolment attempts from one address in the last 15 minutes (counts this one). */
  private tooManyTries(from: string): boolean {
    const now = Date.now();
    const tries = (this.enrolTries.get(from) ?? []).filter((t) => t > now - 15 * 60_000);
    tries.push(now);
    this.enrolTries.set(from, tries);
    return tries.length > ENROL_ATTEMPTS;
  }

  /** Turn a one-time code and a new key into the agent's certificate (both link modes). */
  private async enrolWith(from: string, req: EnrolRequest, countTry = true): Promise<{ status: number; body: EnrolResponse | { message: string } }> {
    if (countTry && this.tooManyTries(from)) return { status: 429, body: { message: "Too many attempts. Wait a while." } };
    const { code, publicKey, proof } = req;
    let key: KeyObject;
    try {
      key = p256PublicKey(publicKey);
    } catch {
      return { status: 400, body: { message: "The key must be an EC P-256 public key." } };
    }
    if (!verifyProof(key, enrolProofText(code, publicKey), proof)) return { status: 400, body: { message: "The proof does not match the key." } };

    const agent = this.store.agents.takeCode(code);
    if (!agent) {
      this.audit.record("agent_enrol_refused", { from });
      return { status: 403, body: { message: "That code is unknown, used or expired. Ask an admin for a new one." } };
    }
    const cert = this.ca.issueAgent(agent.id, publicKey);
    const revoked = this.store.agents.activate(agent.id, cert.serial, cert.notAfter);
    for (const id of revoked) this.dropAgent(id, "replaced by a newly enrolled server");
    this.audit.record("agent_enrolled", { from, agent: agent.id, name: agent.name, serial: cert.serial, expires: cert.notAfter.toISOString(), revoked });
    this.logger.log(`Enrolled the server "${agent.name}".`);
    this.changed();
    return { status: 200, body: { agentId: agent.id, name: agent.name, cert: cert.pem, ca: this.ca.caPem, url: this.cfg.agentUrl } satisfies EnrolResponse };
  }

  // ---------- admin ----------

  agents(): AgentView[] {
    this.store.agents.dropExpiredPending();
    return this.store.agents.list().map(({ certSerial: _s, ...a }) => ({
      ...a,
      connected: this.session?.agent.id === a.id && this.connected,
      version: this.session?.agent.id === a.id ? this.session.hello.version : null,
    }));
  }

  /** Revoke a server: its certificate stops working at once and an open link is closed. */
  revoke(id: string): boolean {
    const done = this.store.agents.revoke(id);
    if (done) this.dropAgent(id, "revoked");
    return done;
  }

  private dropAgent(id: string, why: string) {
    const s = this.session;
    if (s?.agent.id !== id) return;
    s.ws?.close(4403, why);
    this.endSession(`The server's agent was ${why}, so the instruction stopped.`);
  }

  // ---------- the link ----------

  private accept(ws: LinkSocket, agent: AgentRecord, serial: string, from: string) {
    let greeted = false;
    const helloTimer = setTimeout(() => ws.close(4408, "no hello"), HELLO_MS);
    let tokens = RATE_BURST;
    let last = Date.now();

    ws.on("message", (data, isBinary) => {
      const now = Date.now();
      tokens = Math.min(RATE_BURST, tokens + ((now - last) / 1000) * RATE_PER_S);
      last = now;
      if (--tokens < 0) return ws.close(4429, "too many messages");

      let parsed: ReturnType<typeof AgentFrame.safeParse>;
      try {
        parsed = AgentFrame.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return ws.close(4400, "not JSON");
      }
      if (!parsed.success) {
        this.logger.warn(`a frame from the agent was not understood: ${parsed.error.issues[0]?.message}`);
        return ws.close(4400, "not understood");
      }
      const frame = parsed.data;
      if (!greeted) {
        if (frame.t !== "hello") return ws.close(4400, "hello first");
        greeted = true;
        clearTimeout(helloTimer);
        this.store.agents.seen(agent.id, serial);
        this.greet(ws, agent, frame, from);
        return;
      }
      const s = this.session;
      if (!s || s.ws !== ws || frame.t === "hello") return ws.close(4400, "unexpected");
      try {
        if (frame.t === "ack") return s.peer.acknowledge(frame.ack);
        if (!s.peer.receive(frame.seq, frame.ack)) return;
      } catch (err) {
        this.logger.warn(`link out of step: ${String(err)}`);
        return ws.close(4400, "out of step");
      }
      this.scheduleAck(s);
      this.handle(frame.msg, s);
    });

    ws.on("close", () => {
      clearTimeout(helloTimer);
      const s = this.session;
      if (!s || s.ws !== ws) return;
      s.ws = null;
      if (this.stopping) return;
      this.logger.warn(`The agent disconnected; waiting ${this.cfg.linkGraceMs / 1000}s for it to come back.`);
      this.audit.record("agent_disconnected", { from, agent: agent.id });
      s.grace = setTimeout(() => this.endSession(), this.cfg.linkGraceMs);
      this.changed();
    });
  }

  /** hello: resume the session it names, or start a new one. */
  private greet(ws: LinkSocket, agent: AgentRecord, hello: AgentHello, from: string) {
    const old = this.session;
    let resend: ReturnType<LinkPeer<GatewayToAgent>["resume"]> = null;
    if (old && old.agent.id === agent.id && hello.session === old.id) resend = old.peer.resume(hello.received);
    if (old && old.ws && old.ws !== ws) {
      old.ws.removeAllListeners("close");
      old.ws.close(4409, "replaced by a newer connection");
    }

    if (old && resend) {
      clearTimeout(old.grace);
      old.ws = ws;
      old.hello = hello;
      this.sendFrame(ws, { t: "welcome", session: old.id, resumed: true, received: old.peer.received });
      for (const f of resend) this.sendFrame(ws, { t: "msg", ...f });
      this.logger.log(`Agent "${agent.name}" back; resumed the session (${resend.length} message(s) sent again).`);
      this.audit.record("agent_resumed", { from, agent: agent.id, resent: resend.length });
      this.changed();
      return;
    }

    if (old) this.endSession();
    const session: Session = { id: randomUUID(), agent, peer: new LinkPeer(), ws, hello };
    this.session = session;
    this.sendFrame(ws, { t: "welcome", session: session.id, resumed: false, received: 0 });
    this.audit.record("agent_connected", { from, agent: agent.id, name: agent.name, version: hello.version });
    void (async () => {
      for (const fn of this.helloListeners) await Promise.resolve(fn(hello)).catch((err) => this.logger.warn(`after hello: ${String(err)}`));
      this.logger.log(`Agent connected: "${agent.name}" (version ${hello.version}).`);
      this.changed();
    })();
  }

  /** The session is over (no resume): what waited on it ends now. */
  private endSession(lost = "Lost the connection to the server's agent, so the instruction stopped. Changes made so far stay (and can be undone once it is back).") {
    const s = this.session;
    if (!s) return;
    clearTimeout(s.grace);
    this.session = null;
    this.ai.cancelAll(s.agent.id);
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new AgentError(503, NOT_CONNECTED));
      this.pending.delete(id);
    }
    const running = this.stopping ? [] : [...this.tasks.values()];
    this.tasks.clear();
    this.taskInfo.clear();
    for (const report of running) report({ kind: "done", status: "stopped", text: lost, usage: NO_USAGE });
    this.changed();
  }

  private readonly ackTimers = new WeakMap<Session, NodeJS.Timeout>();
  /** Acknowledge soon, unless a message going out carries it first. */
  private scheduleAck(s: Session) {
    if (this.ackTimers.has(s)) return;
    this.ackTimers.set(
      s,
      setTimeout(() => {
        this.ackTimers.delete(s);
        if (s.ws) this.sendFrame(s.ws, { t: "ack", ack: s.peer.received });
      }, 200),
    );
  }

  private sendFrame(ws: LinkSocket, frame: GatewayFrame) {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(frame));
  }

  private handle(msg: AgentToGateway, s: Session) {
    switch (msg.type) {
      case "ai_status":
        // An agent from before 0.6.0, which calls the AI with its own key. This gateway checks the AI itself.
        break;
      case "ai_call": {
        const task = this.taskInfo.get(msg.taskId);
        if (!task) {
          this.send({ type: "ai_result", id: msg.id, ok: false, error: { status: 409, code: "no_such_task", message: "No running task with that id on this server." } });
          this.audit.record("ai_call_refused", { agent: s.agent.id, task: msg.taskId, reason: "no such task" });
          break;
        }
        const agent = s.agent.id;
        void this.ai.call(msg.id, msg.body, { agent, taskId: task.taskId, user: task.user, conversationId: task.conversationId, workspaceId: task.workspaceId, model: task.model }, (reply) => {
          // Only into the session that asked: after a new session, nobody there is waiting for it.
          if (this.session === s) this.send(reply);
        });
        break;
      }
      case "ai_cancel":
        this.ai.cancel(msg.id, s.agent.id);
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
        if (msg.event.kind === "done") {
          this.tasks.delete(msg.taskId);
          this.taskInfo.delete(msg.taskId);
        }
        report(msg.event);
        break;
      }
      case "renew":
        this.renew(msg, s);
        break;
    }
  }

  /** A new certificate for the agent's new key; the old one works until the new one is used. */
  private renew(msg: Extract<AgentToGateway, { type: "renew" }>, s: Session) {
    const answer = (ok: boolean, extra: { cert?: string; message?: string }) => this.send({ type: "renewed", id: msg.id, ok, ...extra });
    let key: KeyObject;
    try {
      key = p256PublicKey(msg.publicKey);
    } catch {
      return answer(false, { message: "The key must be an EC P-256 public key." });
    }
    if (!verifyProof(key, renewProofText(s.agent.id, msg.publicKey), msg.proof)) return answer(false, { message: "The proof does not match the key." });
    const current = this.store.agents.byId(s.agent.id);
    if (current?.status !== "active") return answer(false, { message: "This server was revoked." });
    const cert = this.ca.issueAgent(s.agent.id, msg.publicKey);
    this.store.agents.renewed(s.agent.id, cert.serial, cert.notAfter);
    this.audit.record("agent_renewed", { agent: s.agent.id, serial: cert.serial, expires: cert.notAfter.toISOString() });
    this.logger.log(`Renewed the certificate of "${s.agent.name}" until ${cert.notAfter.toISOString().slice(0, 10)}.`);
    answer(true, { cert: cert.pem });
  }

  private changed() {
    for (const fn of this.changeListeners) fn();
  }

  /** Into the session: sent now if connected, else when the agent resumes. */
  private send(msg: GatewayToAgent): boolean {
    const s = this.session;
    if (!s) return false;
    const frame = s.peer.send(msg);
    if (s.peer.overflowed) {
      this.logger.warn("Too much waiting for the agent; ending the session.");
      s.ws?.close(4413, "too much to resume");
      this.endSession();
      return false;
    }
    if (s.ws) this.sendFrame(s.ws, { t: "msg", ...frame });
    return true;
  }

  // ---------- used by the rest of the gateway ----------

  /**
   * Ask the agent; rejects with an AgentError (503 when it is not connected or does not answer).
   * With `waitForResume`, a request made while the link is briefly down waits for it to come back.
   */
  request<T>(method: RequestMethod, params: unknown = {}, opts: { waitForResume?: boolean } = {}): Promise<T> {
    if (!this.connected && !(opts.waitForResume && this.session)) return Promise.reject(new AgentError(503, NOT_CONNECTED));
    if (this.pending.size >= MAX_PENDING) return Promise.reject(new AgentError(503, "The server's agent is busy. Try again in a moment."));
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
    this.taskInfo.set(task.taskId, task);
    if (!this.send({ type: "task_start", ...task })) {
      this.tasks.delete(task.taskId);
      this.taskInfo.delete(task.taskId);
      return false;
    }
    return true;
  }

  taskMode(taskId: string, mode: Extract<GatewayToAgent, { type: "task_mode" }>["mode"]) {
    if (this.tasks.has(taskId)) this.send({ type: "task_mode", taskId, mode });
  }

  /** Not approved (approving is the "approve" request, with the passkey's signature). */
  taskApproval(taskId: string, requestId: string, outcome: Extract<GatewayToAgent, { type: "task_approval" }>["outcome"]) {
    if (this.tasks.has(taskId)) this.send({ type: "task_approval", taskId, requestId, outcome });
  }

  taskStop(taskId: string) {
    if (this.tasks.has(taskId)) this.send({ type: "task_stop", taskId });
  }
}

function verifyProof(key: KeyObject, text: string, proof: string): boolean {
  try {
    const sig = Buffer.from(proof, "base64");
    return sig.length > 0 && sig.length < 200 && createVerify("sha256").update(text).verify(key, sig);
  } catch {
    return false;
  }
}

