/**
 * The agent's only connection: a WebSocket it opens to the gateway and keeps
 * open, reconnecting with growing waits. Nothing connects in to this server.
 *
 * Mutual TLS 1.3: the agent trusts only the gateway's private CA (from
 * enrolment) and shows its own certificate. Every frame from the gateway is
 * validated. Messages are numbered and acknowledged (LinkPeer): after a short
 * drop the agent resumes its session, gets what it missed, and running
 * instructions go on; after linkGraceMs they stop. The certificate renews
 * itself over the link well before it runs out.
 */
import fs from "node:fs";
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import { DEFAULT_DELETE_MAX_FILES, RULE_EFFECTS, RULE_KINDS, deleteTool, ruleText, type AgentTool } from "@outpost/agent";
import {
  GatewayFrame,
  LinkPeer,
  MAX_LINK_MESSAGE_BYTES,
  PasskeyAssertion,
  PasskeyRegistration,
  type AgentFrame,
  type AgentToGateway,
  type GatewayToAgent,
} from "@outpost/shared";
import type { KeyObject } from "node:crypto";
import WebSocket from "ws";
import { z } from "zod";
import { AiRelayService } from "./ai-relay.service.js";
import { AuditService } from "./audit.service.js";
import { CONFIG, type AgentConfig } from "./config.js";
import { AgentStore } from "./db/store.js";
import { listFiles, readFile } from "./files.js";
import { certExpiry, enrol, loadIdentity, renewKey, saveIdentity, withNewCert, type Identity } from "./identity.js";
import { sealAsAgent } from "@outpost/shared/seal";
import { createPrivateKey } from "node:crypto";
import { SnapshotsService, UndoError } from "./snapshots.service.js";
import { PasskeysService } from "./passkeys.service.js";
import { RuleError, RulesService, type RuleChange } from "./rules.service.js";
import { ApproveError, TasksService } from "./tasks.service.js";
import { WebAuthnError } from "./webauthn.js";
import { ProcessSet, processTools } from "./commands/process-tools.js";
import { buildCatalog, type CatalogSource } from "./tool-catalog.js";
import { WorkspaceError, WorkspacesService } from "./workspaces.service.js";

export const AGENT_VERSION = "0.7.0";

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
  commands: z.boolean().optional(),
  commandHosts: z.array(z.string().max(253)).max(20).optional(),
  taskLimits: z.object({ steps: z.number(), tokens: z.number(), minutes: z.number() }).nullable().optional(),
});
const UserParams = z.object({ user: z.string().min(1).max(100) });
const RuleChangeParams = z.union([
  z.object({ op: z.literal("add"), rule: z.object({ effect: z.enum(RULE_EFFECTS), kind: z.enum(RULE_KINDS), pattern: z.string().max(300) }) }),
  z.object({ op: z.literal("remove"), id: z.string().max(64) }),
]);
const AutoParams = UserParams.extend({ workspaceId: z.number().int().positive(), minutes: z.union([z.literal(15), z.literal(30), z.literal(60)]) });
const UndoParams = z.object({ changeId: z.string().uuid(), conversationId: z.string().max(64) });

/** Frames from the gateway: a burst of this many, refilled at this rate per second. */
const RATE_BURST = 500;
const RATE_PER_S = 200;

@Injectable()
export class LinkService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Link");
  private ws: WebSocket | null = null;
  private stopping = false;
  private wait = 1_000;
  private retryTimer?: NodeJS.Timeout;
  private heartbeat?: NodeJS.Timeout;
  private connectedOnce = false;
  private identity: Identity | null = null;
  /** The session to resume after a drop, and its numbered messages. */
  private sessionId: string | null = null;
  private peer = new LinkPeer<AgentToGateway>();
  private welcomed = false;
  private grace?: NodeJS.Timeout;
  private ackTimer?: NodeJS.Timeout;
  private waitingNotice = false;
  /** A renewal in flight: the new key, until its certificate arrives. */
  private renewing: { id: string; key: KeyObject } | null = null;

  constructor(
    @Inject(CONFIG) private readonly cfg: AgentConfig,
    private readonly audit: AuditService,
    private readonly workspaces: WorkspacesService,
    private readonly tasks: TasksService,
    private readonly snapshots: SnapshotsService,
    private readonly store: AgentStore,
    private readonly ai: AiRelayService,
    private readonly passkeys: PasskeysService,
    private readonly rules: RulesService,
  ) {}

  onApplicationBootstrap() {
    this.ai.attach((msg) => this.send(msg));
    void this.connect();
  }

  onModuleDestroy() {
    this.stopping = true;
    clearTimeout(this.retryTimer);
    clearTimeout(this.grace);
    clearInterval(this.heartbeat);
    this.tasks.stopAll();
    this.ws?.close(1001, "agent stopping");
  }

  /** Our identity, enrolling first if a code is waiting (from the environment or a local gateway). */
  private async ensureIdentity(): Promise<Identity | null> {
    if (this.identity) return this.identity;
    this.identity = loadIdentity(this.cfg.identityDir);
    if (this.identity) return this.identity;
    const fromFile = fs.existsSync(this.cfg.localEnrolFile) ? fs.readFileSync(this.cfg.localEnrolFile, "utf8").trim() : null;
    const code = this.cfg.enrolCode ?? fromFile;
    if (!code) {
      if (!this.waitingNotice) this.logger.warn("Not enrolled yet. Get a code on the gateway's admin page, then run: pnpm enrol <code>");
      this.waitingNotice = true;
      return null;
    }
    try {
      const id = await enrol(code);
      saveIdentity(this.cfg.identityDir, id);
      if (fromFile && code === fromFile) fs.rmSync(this.cfg.localEnrolFile, { force: true });
      this.logger.log(`Enrolled as "${id.name}"; certificate valid until ${certExpiry(id).toISOString().slice(0, 10)}.`);
      this.audit.record("enrolled", { agent: id.agentId, name: id.name, gateway: id.url });
      this.identity = id;
      return id;
    } catch (err) {
      this.logger.warn(`Enrolment failed: ${err instanceof Error ? err.message : String(err)}`);
      return null;
    }
  }

  private async connect() {
    if (this.stopping) return;
    const id = await this.ensureIdentity();
    if (!id) return this.retry();
    const url = this.cfg.gatewayLink ?? id.url;
    if (id.mode === "sealed") return this.connectSealed(url, id);
    const ws = new WebSocket(url, {
      key: id.key,
      cert: id.cert,
      ca: [id.ca],
      minVersion: "TLSv1.3",
      maxPayload: MAX_LINK_MESSAGE_BYTES,
      handshakeTimeout: 15_000,
    });
    this.attach(ws, false);
  }

  /**
   * The sealed link: a plain WebSocket (any HTTPS proxy may be in front), then the handshake
   * inside it, where the gateway must prove it holds a key from our CA and we show our certificate.
   */
  private connectSealed(url: string, id: Identity) {
    const raw = new WebSocket(url, { maxPayload: MAX_LINK_MESSAGE_BYTES, handshakeTimeout: 15_000 });
    this.ws = raw;
    let attached = false;
    raw.on("error", (err) => {
      if (!attached && (!this.connectedOnce || this.wait <= 1_000)) this.logger.warn(`Gateway not reachable (${err.message}).`);
    });
    raw.on("unexpected-response", (_req, res) => this.logger.warn(`The gateway refused the link (${res.statusCode}).`));
    raw.on("close", () => {
      if (attached || this.ws !== raw) return;
      this.ws = null;
      this.retry();
    });
    raw.once("open", async () => {
      try {
        const seal = await sealAsAgent(raw, url, { ca: id.ca }, { signKey: createPrivateKey(id.key) });
        const verdict = await seal.authenticate(seal.signLink(id.cert));
        if (verdict.t !== "ok") {
          this.logger.warn(
            verdict.t === "refused" && verdict.status === 401
              ? "The gateway refused this agent's certificate (revoked, or enrolled again elsewhere). Enrol again with a new code: pnpm enrol <code>"
              : `The gateway refused the link: ${verdict.t === "refused" ? verdict.message : "unexpected answer"}`,
          );
          raw.close(1000, "refused");
          return;
        }
        attached = true;
        // Same handling as a TLS socket from here on: SealedSocket opens and seals each frame.
        this.attach(seal.socket as unknown as WebSocket, true);
      } catch (err) {
        this.logger.warn(`Sealed link handshake failed: ${err instanceof Error ? err.message : String(err)}`);
        raw.terminate();
      }
    });
  }

  /** Listen on the link's socket; `openNow` when it is already open (sealed, after the handshake). */
  private attach(ws: WebSocket, openNow: boolean) {
    this.ws = ws;
    this.welcomed = false;
    let tokens = RATE_BURST;
    let last = Date.now();

    const onOpen = () => {
      this.connectedOnce = true;
      this.frame(ws, {
        t: "hello",
        version: AGENT_VERSION,
        session: this.sessionId,
        received: this.peer.received,
        firstWorkspace: this.cfg.firstWorkspace ? { name: this.cfg.firstWorkspace.split(/[\\/]/).pop() || "Workspace", path: this.cfg.firstWorkspace } : null,
      });
      // No answer to a ping: the link is dead; drop it and dial again.
      let answered = true;
      clearInterval(this.heartbeat);
      this.heartbeat = setInterval(() => {
        if (!answered) return ws.terminate();
        answered = false;
        ws.once("pong", () => (answered = true));
        ws.ping();
      }, this.cfg.linkHeartbeatMs);
    };
    if (openNow) onOpen();
    else ws.on("open", onOpen);
    ws.on("message", (data, isBinary) => {
      const now = Date.now();
      tokens = Math.min(RATE_BURST, tokens + ((now - last) / 1000) * RATE_PER_S);
      last = now;
      if (--tokens < 0) return ws.close(4429, "too many messages");
      let parsed: ReturnType<typeof GatewayFrame.safeParse>;
      try {
        parsed = GatewayFrame.safeParse(isBinary ? undefined : JSON.parse(data.toString()));
      } catch {
        return ws.close(4400, "not JSON");
      }
      if (!parsed.success) {
        this.logger.warn(`a frame from the gateway was not understood: ${parsed.error.issues[0]?.message}`);
        return ws.close(4400, "not understood");
      }
      const frame = parsed.data;
      try {
        if (frame.t === "welcome") return this.welcome(ws, frame);
        if (!this.welcomed) return ws.close(4400, "welcome first");
        if (frame.t === "ack") return this.peer.acknowledge(frame.ack);
        if (!this.peer.receive(frame.seq, frame.ack)) return;
      } catch (err) {
        this.logger.warn(`link out of step: ${String(err)}`);
        return ws.close(4400, "out of step");
      }
      this.scheduleAck(ws);
      void this.handle(frame.msg).catch((err) => this.logger.warn(`message failed: ${String(err)}`));
    });
    ws.on("unexpected-response", (_req, res) => {
      this.logger.warn(
        res.statusCode === 401
          ? "The gateway refused this agent's certificate (revoked, or enrolled again elsewhere). Enrol again with a new code: pnpm enrol <code>"
          : `The gateway refused the link (${res.statusCode}).`,
      );
    });
    ws.on("error", (err) => {
      if (!this.connectedOnce || this.wait <= 1_000) this.logger.warn(`Gateway not reachable (${err.message}).`);
    });
    ws.on("close", (code, reason) => {
      clearInterval(this.heartbeat);
      if (this.ws !== ws) return;
      this.ws = null;
      if (code === 4403) {
        this.logger.warn(`The gateway ended this agent's access: ${reason.toString() || "revoked"}. Enrol again with a new code.`);
        this.endSession();
      }
      if (this.welcomed) {
        this.audit.record("link_lost", { code });
        this.logger.warn(`Lost the gateway; running instructions wait ${this.cfg.linkGraceMs / 1000}s for it to come back.`);
        clearTimeout(this.grace);
        this.grace = setTimeout(() => this.endSession(), this.cfg.linkGraceMs);
      }
      this.welcomed = false;
      this.renewing = null;
      this.retry();
    });
  }

  /** The gateway's answer to hello: resume (send what it missed) or start over. */
  private welcome(ws: WebSocket, w: Extract<GatewayFrame, { t: "welcome" }>) {
    const resend = w.resumed && w.session === this.sessionId ? this.peer.resume(w.received) : null;
    clearTimeout(this.grace);
    if (resend) {
      for (const f of resend) this.frame(ws, { t: "msg", ...f });
      this.logger.log(`Back with the gateway; resumed (${resend.length} message(s) sent again).`);
      this.audit.record("link_resumed", { resent: resend.length });
    } else {
      if (this.sessionId) this.endSession();
      this.sessionId = w.session;
      this.peer = new LinkPeer();
      this.logger.log(`Connected to the gateway at ${this.cfg.gatewayLink ?? this.identity!.url}`);
      this.audit.record("link_connected", { gateway: this.cfg.gatewayLink ?? this.identity!.url });
    }
    this.welcomed = true;
    this.wait = 1_000;
    this.maybeRenew();
  }

  /** The session is over: instructions that ran in it stop, and nothing more is reported for them. */
  private endSession() {
    clearTimeout(this.grace);
    if (this.tasks.count) this.logger.warn("The gateway did not come back in time; stopping running instructions.");
    this.tasks.stopAll();
    this.ai.failAll();
    this.sessionId = null;
    this.peer = new LinkPeer();
  }

  /** Ask for a new certificate once the current one is getting old (one try per connection). */
  private maybeRenew() {
    const id = this.identity;
    if (!id || this.renewing) return;
    const left = certExpiry(id).getTime() - Date.now();
    if (left > this.cfg.renewBeforeHours * 3600_000) return;
    const { privateKey, publicKey, proof } = renewKey(id.agentId);
    this.renewing = { id: crypto.randomUUID(), key: privateKey };
    this.logger.log(`Certificate ends ${certExpiry(id).toISOString().slice(0, 10)}; asking the gateway for a new one.`);
    this.send({ type: "renew", id: this.renewing.id, publicKey, proof });
  }

  private renewed(msg: Extract<GatewayToAgent, { type: "renewed" }>) {
    const r = this.renewing;
    if (!r || r.id !== msg.id || !this.identity) return;
    if (!msg.ok || !msg.cert) {
      this.logger.warn(`The gateway did not renew the certificate: ${msg.message ?? "no reason given"}`);
      return;
    }
    try {
      const next = withNewCert(this.identity, r.key, msg.cert);
      saveIdentity(this.cfg.identityDir, next); // checks the certificate is from the CA and for this key
      this.identity = next;
      this.audit.record("certificate_renewed", { expires: certExpiry(next).toISOString() });
      this.logger.log(`New certificate saved, valid until ${certExpiry(next).toISOString().slice(0, 10)}; used from the next connection.`);
    } catch (err) {
      this.logger.warn(`The renewed certificate was not usable: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private retry() {
    if (this.stopping) return;
    clearTimeout(this.retryTimer);
    // Not unref'd: waiting for the gateway is what keeps the agent running.
    this.retryTimer = setTimeout(() => void this.connect(), this.wait);
    this.wait = Math.min(this.wait * 2, this.cfg.maxReconnectMs);
  }

  private frame(ws: WebSocket, f: AgentFrame) {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(f));
  }

  /** Acknowledge soon, unless a message going out carries it first. */
  private scheduleAck(ws: WebSocket) {
    if (this.ackTimer) return;
    this.ackTimer = setTimeout(() => {
      this.ackTimer = undefined;
      if (this.ws === ws && this.welcomed) this.frame(ws, { t: "ack", ack: this.peer.received });
    }, 200);
  }

  /** Into the session: sent now if connected, else when it resumes. False if there is no session. */
  private send(msg: AgentToGateway): boolean {
    if (!this.sessionId) return false;
    const f = this.peer.send(msg);
    if (this.peer.overflowed) {
      this.logger.warn("Too much waiting for the gateway; ending the session.");
      this.ws?.close(4413, "too much to resume");
      this.endSession();
      return false;
    }
    if (this.ws && this.welcomed) this.frame(this.ws, { t: "msg", ...f });
    return true;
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
          const known = err instanceof RequestError || err instanceof WorkspaceError || err instanceof UndoError || err instanceof RuleError;
          if (!known) this.logger.warn(`${msg.method} failed: ${String(err)}`);
          const status = err instanceof RequestError || err instanceof WorkspaceError || err instanceof RuleError ? err.status : err instanceof UndoError ? 409 : 500;
          this.send({ type: "response", id: msg.id, ok: false, status, message: known ? (err as Error).message : msg.method === "undo" ? PARTWAY : "The server's agent failed to do that." });
        }
        break;
      case "task_start": {
        // Events of a task belong to the session it started in; after a new session they are dropped.
        const peer = this.peer;
        const report = (event: Parameters<Parameters<TasksService["run"]>[1]>[0]) => {
          if (this.peer === peer) this.send({ type: "task_event", taskId: msg.taskId, event });
        };
        if (this.tasks.count >= this.cfg.maxTasks) {
          report({ kind: "done", status: "stopped", text: `This server already runs ${this.cfg.maxTasks} instructions. Try again when one has finished.`, usage: { input: 0, output: 0, cached: 0 } });
          break;
        }
        void this.tasks.run(msg, report);
        break;
      }
      case "task_mode":
        this.tasks.setMode(msg.taskId, msg.mode);
        break;
      case "task_approval":
        this.tasks.answer(msg.taskId, msg.requestId, msg.outcome);
        break;
      case "task_stop":
        this.tasks.stop(msg.taskId);
        break;
      case "ai_result":
      case "ai_retry":
        this.ai.handle(msg);
        break;
      case "renewed":
        this.renewed(msg);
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
          commands: this.workspaces.commands,
          taskLimits: this.workspaces.taskLimits,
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
      case "passkeys_list": {
        const p = parse(UserParams, params);
        return { required: this.passkeys.required, origins: this.cfg.approvalOrigins, items: this.passkeys.list(p.user) };
      }
      case "passkey_add": {
        const p = parse(UserParams.extend({ passkey: PasskeyRegistration }), params);
        return this.passkeyCall(() => this.passkeys.add({ user: p.user, ...p.passkey }));
      }
      case "passkey_remove": {
        const p = parse(UserParams.extend({ id: z.string().max(1_400) }), params);
        if (!this.passkeys.remove(p.user, p.id)) throw new RequestError(404, "No such passkey.");
        return { ok: true };
      }
      case "approve": {
        const p = parse(z.object({ taskId: z.string().max(64), requestId: z.string().max(64), assertion: PasskeyAssertion.optional() }), params);
        try {
          this.tasks.approve(p.taskId, p.requestId, p.assertion);
        } catch (err) {
          if (err instanceof ApproveError) throw new RequestError(err.status, err.message);
          throw err;
        }
        return { ok: true };
      }
      case "auto_challenge": {
        const p = parse(AutoParams, params);
        if (!this.passkeys.required) return { required: false };
        return this.passkeyCall(() => ({ required: true, ...this.passkeys.autoChallenge(p.user, p.workspaceId, p.minutes) }));
      }
      case "auto_grant": {
        const p = parse(AutoParams.extend({ challenge: z.string().max(100), assertion: PasskeyAssertion }), params);
        return this.passkeyCall(() => ({ until: this.passkeys.grantAuto(p.user, p.workspaceId, p.minutes, p.challenge, p.assertion).toISOString() }));
      }
      case "rules_list":
        return { rules: this.rules.list().map((r) => ({ ...r, text: ruleText(r) })), access: this.workspaces.access };
      case "rules_challenge": {
        const p = parse(UserParams.extend({ change: RuleChangeParams }), params);
        return this.rules.challenge(p.user, p.change as RuleChange);
      }
      case "rules_change": {
        const p = parse(UserParams.extend({ change: RuleChangeParams, challenge: z.string().max(100).optional(), assertion: PasskeyAssertion.optional() }), params);
        const signed = p.challenge && p.assertion ? { challenge: p.challenge, assertion: p.assertion } : undefined;
        const rules = this.rules.apply(p.user, p.change as RuleChange, signed);
        return { rules: rules.map((r) => ({ ...r, text: ruleText(r) })) };
      }
      default:
        throw new RequestError(400, "Unknown request.");
    }
  }

  /** A passkey check that failed goes back as a 403 with its reason. */
  private passkeyCall<T>(fn: () => T): T {
    try {
      return fn();
    } catch (err) {
      if (err instanceof WebAuthnError) throw new RequestError(403, err.message);
      throw err;
    }
  }

  /** Put back the files one change touched; only for the conversation it belongs to. */
  private async undo(p: z.infer<typeof UndoParams>) {
    const change = this.store.changes.get(p.changeId);
    if (!change || change.conversationId !== p.conversationId) throw new RequestError(404, "That change is not part of this conversation, or this server no longer has it.");
    if (change.undoneAt) throw new RequestError(409, "That change was already undone.");
    if (change.area) {
      // A change in a system folder (like /etc), outside the working folder.
      await this.snapshots.undoArea(change, await this.workspaces.areaGuard(change.area));
      const at = this.store.changes.markUndone(change.id);
      this.audit.record("change_undone", { conversation: p.conversationId, change: change.id, area: change.area, files: change.files });
      return { at, workspace: change.area, files: change.files, createdDirs: change.createdDirs };
    }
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
      {
        id: "commands",
        label: "Commands",
        description:
          this.workspaces.commands.sandbox === "bwrap"
            ? "Programs run in a sandbox, one command at a time or kept running for a task (a web app): only the workspace can be changed, no network except the sites a workspace allows. Turned on per workspace."
            : this.workspaces.commands.sandbox === "none"
              ? "Programs run WITHOUT a sandbox on this server (development setting). Turned on per workspace."
              : `Off on this server: ${this.workspaces.commands.reason}.`,
        installed: this.workspaces.commands.sandbox !== "off",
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
            // Each task gets its own programs' tools: the same ones, wherever commands are on.
            if (rt.commands) tools.push(...processTools(rt.commands, new ProcessSet()));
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
