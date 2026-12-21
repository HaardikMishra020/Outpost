/**
 * Settings the admin page may change, always inside the limits from the server config.
 */
import { MODEL_NAMES, type ModelChoice, type ModelName } from "@outpost/shared";
import type { Database } from "./database.js";

export type AdminSettings = {
  allowedModels: ModelName[];
  defaultModel: ModelName;
  retentionDays: number;
};

export type SettingsLimits = {
  /** The default model from the server config. */
  configModel: ModelName;
  /** The longest the admin may keep conversations. */
  maxRetentionDays: number;
};

export class SettingsRepo {
  constructor(
    private readonly d: Database,
    readonly limits: SettingsLimits,
  ) {}

  private read(key: string): unknown {
    const r = this.d.db.prepare("SELECT value FROM settings WHERE key = ?").get(key) as { value: string } | undefined;
    return r ? JSON.parse(r.value) : undefined;
  }

  get(): AdminSettings {
    const stored = (this.read("admin") ?? {}) as Partial<AdminSettings>;
    const allowed = (stored.allowedModels ?? [...MODEL_NAMES]).filter((m): m is ModelName => (MODEL_NAMES as readonly string[]).includes(m));
    const allowedModels = allowed.length ? allowed : [this.limits.configModel];
    const def = stored.defaultModel && allowedModels.includes(stored.defaultModel) ? stored.defaultModel : undefined;
    return {
      allowedModels,
      defaultModel: def ?? (allowedModels.includes(this.limits.configModel) ? this.limits.configModel : allowedModels[0]!),
      retentionDays: Math.min(stored.retentionDays ?? this.limits.maxRetentionDays, this.limits.maxRetentionDays),
    };
  }

  /** Validates against the limits; throws a message for the admin page on bad input. */
  set(next: AdminSettings): AdminSettings {
    const allowedModels = [...new Set(next.allowedModels)];
    if (!allowedModels.length) throw new Error("Allow at least one model.");
    if (allowedModels.some((m) => !(MODEL_NAMES as readonly string[]).includes(m))) throw new Error("Unknown model.");
    if (!allowedModels.includes(next.defaultModel)) throw new Error("The default model must be one of the allowed models.");
    const days = next.retentionDays;
    if (!Number.isInteger(days) || days < 1 || days > this.limits.maxRetentionDays) {
      throw new Error(`Keep conversations between 1 and ${this.limits.maxRetentionDays} days (the server's limit).`);
    }
    const value: AdminSettings = { allowedModels, defaultModel: next.defaultModel, retentionDays: days };
    this.d.db
      .prepare("INSERT INTO settings (key, value) VALUES ('admin', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(JSON.stringify(value));
    return value;
  }

  models(): ModelChoice {
    const s = this.get();
    return { allowed: s.allowedModels, default: s.defaultModel };
  }

  isAllowedModel(m: string): m is ModelName {
    return (this.get().allowedModels as string[]).includes(m);
  }
}
