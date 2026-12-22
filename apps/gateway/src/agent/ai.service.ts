/**
 * The AI, called from here with this gateway's key. Agents hold no key: a task
 * running on an agent asks over the link (ai_call), and this calls the AI
 * gateway's POST /v1/respond and sends the reply back (ai_result).
 *
 * Only for a task that is running on that agent, with a model this gateway
 * offers, a few calls at a time per agent. Each call is audited (tokens and
 * time, never the content). Also polls the free GET /health once a minute so
 * the browser can show "AI unavailable" before anyone types.
 */
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import { GatewayClient, GatewayError, type RespondRequest } from "@outpost/agent";
import { MODEL_NAMES, type AiCallBody, type AiCallError, type GatewayStatus, type GatewayToAgent, type ModelName } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";

const EVERY_MS = 60_000;

export const NO_AI_KEY = "No AI gateway key on this Outpost gateway: set AI_GATEWAY_KEY in its settings and restart it.";

type Reply = (msg: Extract<GatewayToAgent, { type: "ai_result" } | { type: "ai_retry" }>) => void;
/** Who a call is for, as the gateway knows the task. */
export type AiCallFor = { agent: string; taskId: string; user: string; conversationId: string; workspaceId: number; model: string };

@Injectable()
export class AiService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("AI gateway");
  private timer?: NodeJS.Timeout;
  private readonly client: GatewayClient | null;
  /** Calls in flight, by the agent's call id. */
  private readonly calls = new Map<string, { agent: string; abort: AbortController }>();
  status: GatewayStatus | null = null;
  /** Models this key may use, from the last /health. Unknown until the first check. */
  keyModels: ModelName[] | null = null;
  private readonly listeners = new Set<() => void>();

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
  ) {
    this.client = cfg.aiKey ? new GatewayClient({ baseUrl: cfg.aiUrl, apiKey: cfg.aiKey }) : null;
  }

  onChange(fn: () => void) {
    this.listeners.add(fn);
  }

  onApplicationBootstrap() {
    if (!this.client) this.logger.warn(NO_AI_KEY);
    void this.check();
    this.timer = setInterval(() => void this.check(), EVERY_MS);
    this.timer.unref();
  }

  onModuleDestroy() {
    clearInterval(this.timer);
    for (const c of this.calls.values()) c.abort.abort();
  }

  async check() {
    let next: GatewayStatus;
    if (!this.client) {
      next = { ok: false, usable: false, reason: NO_AI_KEY, checkedAt: new Date().toISOString() };
    } else {
      try {
        const h = await this.client.health();
        const usable = h.ok && h.app_enabled !== false && h.account?.usable !== false;
        const reason = h.app_enabled === false ? "The application is turned off on the gateway." : (h.account?.reason ?? null);
        next = { ok: h.ok, usable, reason, checkedAt: new Date().toISOString() };
        if (Array.isArray(h.models)) this.keyModels = MODEL_NAMES.filter((m) => h.models!.includes(m));
      } catch (err) {
        next = { ok: false, usable: false, reason: err instanceof Error ? err.message : String(err), checkedAt: new Date().toISOString() };
      }
    }
    const changed = !this.status || this.status.usable !== next.usable || this.status.reason !== next.reason;
    this.status = next;
    if (changed) {
      this.logger.log(next.usable ? "AI gateway is usable" : `AI gateway not usable: ${next.reason ?? "unknown"}`);
      for (const fn of this.listeners) fn();
    }
  }

  /** Calls in flight for this agent. */
  inFlight(agent: string) {
    let n = 0;
    for (const c of this.calls.values()) if (c.agent === agent) n++;
    return n;
  }

  /**
   * One call for a running task. `allowed` is checked by the caller (the task is this agent's and running).
   * Always ends with exactly one ai_result for the id, unless cancelled.
   */
  async call(id: string, body: AiCallBody, task: AiCallFor, reply: Reply): Promise<void> {
    const refuse = (status: number, code: string, message: string) => reply({ type: "ai_result", id, ok: false, error: { status, code, message } });
    if (!this.client) return refuse(503, "no_ai_key", NO_AI_KEY);
    // The model the task was started with, and nothing else (a costlier one would need the person's choice).
    if (body.model !== task.model || !(MODEL_NAMES as readonly string[]).includes(body.model)) {
      return refuse(400, "refused_argument", `This task runs on "${task.model}", not "${body.model}".`);
    }
    if (this.calls.has(id)) return refuse(409, "duplicate_call", "That call is already running.");
    if (this.inFlight(task.agent) >= this.cfg.aiCallsPerAgent) {
      return refuse(429, "too_many_processes", `This server already has ${this.cfg.aiCallsPerAgent} AI calls going.`);
    }

    const abort = new AbortController();
    this.calls.set(id, { agent: task.agent, abort });
    const started = Date.now();
    // The client checks the URL and retries 429/502/503; tell the agent so the person sees why it waits.
    const client = new GatewayClient({
      baseUrl: this.cfg.aiUrl,
      apiKey: this.cfg.aiKey,
      onRetry: (attempt, waitMs, err) => reply({ type: "ai_retry", id, attempt, waitMs, code: err.code }),
    });
    const audited = { agent: task.agent, task: task.taskId, user: task.user, conversation: task.conversationId, workspace: task.workspaceId, model: body.model };
    try {
      const res = await client.respond(body as RespondRequest, abort.signal);
      if (abort.signal.aborted) return;
      this.audit.record("ai_call", { ...audited, ms: Date.now() - started, input: res.usage?.input_tokens ?? 0, output: res.usage?.output_tokens ?? 0, cached: res.usage?.cached_tokens ?? 0 });
      reply({ type: "ai_result", id, ok: true, response: res });
    } catch (err) {
      if (abort.signal.aborted) {
        this.audit.record("ai_call_cancelled", { ...audited, ms: Date.now() - started });
        return;
      }
      const error: AiCallError =
        err instanceof GatewayError
          ? { status: err.status, code: err.code, message: err.detail.slice(0, 2_000) }
          : { status: 502, code: "unreachable", message: `The AI gateway could not be reached: ${err instanceof Error ? err.message : String(err)}`.slice(0, 2_000) };
      this.audit.record("ai_call_failed", { ...audited, ms: Date.now() - started, status: error.status, code: error.code });
      reply({ type: "ai_result", id, ok: false, error });
    } finally {
      this.calls.delete(id);
    }
  }

  cancel(id: string, agent?: string) {
    const c = this.calls.get(id);
    if (c && (!agent || c.agent === agent)) c.abort.abort();
  }

  /** The agent's session ended: nobody is waiting for its answers any more. */
  cancelAll(agent: string) {
    for (const [id, c] of this.calls) if (c.agent === agent) this.cancel(id);
  }
}
