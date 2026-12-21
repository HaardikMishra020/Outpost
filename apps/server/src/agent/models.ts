import type { ModelChoice, ModelName } from "@outpost/shared";
import type { SettingsRepo } from "../db/settings.js";

/**
 * The models users may pick: what the admin allowed, narrowed to what the
 * gateway key may use (once /health has told us).
 */
export function modelChoice(settings: SettingsRepo, keyModels: ModelName[] | null): ModelChoice {
  const s = settings.get();
  const usable = keyModels?.length ? s.allowedModels.filter((m) => keyModels.includes(m)) : s.allowedModels;
  const allowed = usable.length ? usable : s.allowedModels;
  return { allowed, default: allowed.includes(s.defaultModel) ? s.defaultModel : allowed[0]! };
}
