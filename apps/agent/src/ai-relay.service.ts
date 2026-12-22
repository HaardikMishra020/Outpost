/**
 * The AI, reached through the Outpost gateway, which holds the key. A task's
 * loop calls respond() as it would call the AI gateway; this sends an ai_call
 * over the link and waits for the matching ai_result. The reply is treated as
 * untrusted, as before: every tool call in it is checked here.
 *
 * Calls survive a short drop (the link resends both ways). When the session
 * ends, or the task stops, waiting calls fail and the gateway is told to cancel.
 */
import { randomUUID } from "node:crypto";
import { Injectable } from "@nestjs/common";
import { GatewayError, type AiClient, type RespondRequest, type RespondResponse } from "@outpost/agent";
import type { AgentToGateway, GatewayToAgent } from "@outpost/shared";

/** Longer than the gateway's own tries (5 minutes each, three retries): it answers first unless something is wrong. */
const WAIT_MS = 25 * 60_000;

type Waiting = {
  resolve: (r: RespondResponse) => void;
  reject: (e: unknown) => void;
  timer: NodeJS.Timeout;
  onRetry?: (attempt: number, waitMs: number, err: GatewayError) => void;
};

export const LINK_LOST = "Lost the connection to the Outpost gateway, which calls the AI.";

@Injectable()
export class AiRelayService {
  private sender: ((msg: AgentToGateway) => boolean) | null = null;
  private readonly waiting = new Map<string, Waiting>();

  /** The link: how calls go out. False from it means there is no session to send in. */
  attach(send: (msg: AgentToGateway) => boolean) {
    this.sender = send;
  }

  /** A client for one task's loop. */
  forTask(taskId: string, onRetry?: Waiting["onRetry"]): AiClient {
    return { respond: (body, signal) => this.respond(taskId, body, signal, onRetry) };
  }

  get count() {
    return this.waiting.size;
  }

  private respond(taskId: string, body: RespondRequest, signal?: AbortSignal, onRetry?: Waiting["onRetry"]): Promise<RespondResponse> {
    if (signal?.aborted) return Promise.reject(signal.reason);
    const id = randomUUID();
    return new Promise<RespondResponse>((resolve, reject) => {
      const done = () => {
        clearTimeout(timer);
        this.waiting.delete(id);
        signal?.removeEventListener("abort", onAbort);
      };
      const onAbort = () => {
        done();
        this.sender?.({ type: "ai_cancel", id });
        reject(signal!.reason);
      };
      const timer = setTimeout(() => {
        done();
        this.sender?.({ type: "ai_cancel", id });
        reject(new GatewayError(504, "timeout", "The Outpost gateway did not answer for the AI in time."));
      }, WAIT_MS);
      timer.unref();
      this.waiting.set(id, {
        resolve: (r) => {
          done();
          resolve(r);
        },
        reject: (e) => {
          done();
          reject(e);
        },
        timer,
        onRetry,
      });
      signal?.addEventListener("abort", onAbort, { once: true });
      if (!this.sender?.({ type: "ai_call", id, taskId, body })) this.waiting.get(id)?.reject(new GatewayError(503, "link_lost", LINK_LOST));
    });
  }

  /** ai_result and ai_retry from the gateway. */
  handle(msg: Extract<GatewayToAgent, { type: "ai_result" } | { type: "ai_retry" }>) {
    const w = this.waiting.get(msg.id);
    if (!w) return;
    if (msg.type === "ai_retry") {
      w.onRetry?.(msg.attempt, msg.waitMs, new GatewayError(429, msg.code, "busy"));
      return;
    }
    if (msg.ok && isResponse(msg.response)) w.resolve(msg.response);
    else if (msg.ok) w.reject(new GatewayError(502, "bad_reply", "The gateway's answer for the AI was not usable."));
    else w.reject(new GatewayError(msg.error?.status ?? 502, msg.error?.code ?? "failed", msg.error?.message ?? "The AI call failed."));
  }

  /** The session with the gateway ended: no answer is coming for any call. */
  failAll() {
    for (const w of [...this.waiting.values()]) w.reject(new GatewayError(503, "link_lost", LINK_LOST));
  }
}

function isResponse(v: unknown): v is RespondResponse {
  const r = v as RespondResponse | null;
  return !!r && typeof r === "object" && typeof r.output_text === "string";
}
