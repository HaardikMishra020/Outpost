/**
 * Polls the gateway's free GET /health once a minute so the browser can show
 * "AI unavailable" (down, usage limit, app disabled) before anyone types.
 */
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import { GatewayClient } from "@outpost/agent";
import { MODEL_NAMES, type GatewayStatus, type ModelName } from "@outpost/shared";
import { CONFIG, type ServerConfig } from "../config.js";

const EVERY_MS = 60_000;

@Injectable()
export class GatewayStatusService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Gateway");
  private timer?: NodeJS.Timeout;
  status: GatewayStatus | null = null;
  /** Models this key may use, from the last /health. Unknown until the first check. */
  keyModels: ModelName[] | null = null;
  private readonly listeners = new Set<(s: GatewayStatus) => void>();

  constructor(@Inject(CONFIG) private readonly cfg: ServerConfig) {}

  onChange(fn: (s: GatewayStatus) => void) {
    this.listeners.add(fn);
  }

  onApplicationBootstrap() {
    void this.check();
    this.timer = setInterval(() => void this.check(), EVERY_MS);
    this.timer.unref();
  }

  onModuleDestroy() {
    clearInterval(this.timer);
  }

  async check() {
    let next: GatewayStatus;
    try {
      const h = await new GatewayClient({ baseUrl: this.cfg.gatewayUrl, apiKey: this.cfg.apiKey }).health();
      const usable = h.ok && h.app_enabled !== false && h.account?.usable !== false;
      const reason = h.app_enabled === false ? "The application is turned off on the gateway." : (h.account?.reason ?? null);
      next = { ok: h.ok, usable, reason, checkedAt: new Date().toISOString() };
      if (Array.isArray(h.models)) this.keyModels = MODEL_NAMES.filter((m) => h.models!.includes(m));
    } catch (err) {
      next = { ok: false, usable: false, reason: err instanceof Error ? err.message : String(err), checkedAt: new Date().toISOString() };
    }
    const changed = !this.status || this.status.usable !== next.usable || this.status.reason !== next.reason;
    this.status = next;
    if (changed) {
      this.logger.log(next.usable ? "AI gateway is usable" : `AI gateway not usable: ${next.reason ?? "unknown"}`);
      for (const fn of this.listeners) fn(next);
    }
  }
}
