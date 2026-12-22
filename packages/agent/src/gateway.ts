/**
 * Client for the AI gateway's documented API (integration doc, 17 Dec 2026):
 *   POST /v1/respond  one request, one answer; no tools, no saved conversation
 *   GET  /health      key status, allowed models, account state
 *
 * Retries 429, 502 and 503 with waits of 2, 4 and 8 seconds, as the doc says.
 */

export type Model = "micro" | "small" | "medium" | "high";

export type Message = { role: "user" | "assistant"; content: string };

export type RespondRequest = {
  model: Model;
  instructions?: string;
  input: string | Message[];
  output_schema?: Record<string, unknown>;
  think?: boolean;
  /** Label for the gateway's logs only, up to 120 characters. */
  job?: string;
};

export type RespondResponse = {
  id: string;
  model: string;
  output_text: string;
  output_json: unknown;
  usage?: { input_tokens: number; output_tokens: number; cached_tokens?: number };
  duration_ms?: number;
};

export type HealthResponse = {
  ok: boolean;
  app_enabled?: boolean;
  models?: string[];
  account?: { usable: boolean; reason?: string | null; until?: string | null };
  [k: string]: unknown;
};

const HINTS: Record<string, string> = {
  unauthorized: "Check the key, and that this machine's public IP is on the key's allow-list.",
  app_disabled: "The application is turned off on the gateway. Ask the operator.",
  refused_argument: "Often a model this key may not use. Check GET /health for the allowed models.",
  too_many_processes: "Too many calls at once on the gateway.",
  unavailable: "The AI cannot take work right now (for example a usage limit).",
};

export class GatewayError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    /** The message as the AI gateway gave it, without the hint. */
    readonly detail: string,
  ) {
    super(`gateway ${status} ${code}: ${detail}${HINTS[code] ? ` ${HINTS[code]}` : ""}`);
    this.name = "GatewayError";
  }
}

/** What the agent loop needs from the AI: the gateway client itself, or a relay to it. */
export interface AiClient {
  respond(body: RespondRequest, signal?: AbortSignal): Promise<RespondResponse>;
}

const RETRY_STATUSES = new Set([429, 502, 503]);
const RETRY_WAITS_MS = [2_000, 4_000, 8_000];
const TIMEOUT_MS = 5 * 60_000;

export type GatewayOptions = {
  baseUrl: string;
  apiKey: string;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  onRetry?: (attempt: number, waitMs: number, err: GatewayError) => void;
};

export class GatewayClient implements AiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(private readonly opts: GatewayOptions) {
    const url = new URL(opts.baseUrl);
    if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
      throw new Error("The gateway URL must use https.");
    }
    this.baseUrl = url.origin;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  async health(): Promise<HealthResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/health`, {
      headers: { authorization: `Bearer ${this.opts.apiKey}` },
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw await toError(res);
    return (await res.json()) as HealthResponse;
  }

  async respond(body: RespondRequest, signal?: AbortSignal): Promise<RespondResponse> {
    for (let attempt = 0; ; attempt++) {
      const timeout = AbortSignal.timeout(TIMEOUT_MS);
      const res = await this.fetchImpl(`${this.baseUrl}/v1/respond`, {
        method: "POST",
        headers: { authorization: `Bearer ${this.opts.apiKey}`, "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
      if (res.ok) return (await res.json()) as RespondResponse;

      const err = await toError(res);
      const wait = RETRY_WAITS_MS[attempt];
      if (!RETRY_STATUSES.has(res.status) || wait === undefined) throw err;
      this.opts.onRetry?.(attempt + 1, wait, err);
      await this.sleep(wait);
    }
  }
}

/** Errors come as {error: {code, message}}; some routes also add ok: false. */
async function toError(res: Response): Promise<GatewayError> {
  let code = `http_${res.status}`;
  let message = res.statusText || "request failed";
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } };
    if (body?.error?.code) code = body.error.code;
    if (body?.error?.message) message = body.error.message;
  } catch {
    // body was not JSON; keep the status line
  }
  return new GatewayError(res.status, code, message);
}
