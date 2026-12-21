import path from "node:path";
import { fileURLToPath } from "node:url";
import { config as loadEnv } from "dotenv";
import type { Model } from "@outpost/agent";

const spikeDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// One .env at the repo root, shared with the server.
loadEnv({ path: path.join(spikeDir, "..", "..", ".env"), quiet: true });

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing ${name}. Copy .env.example to .env at the repo root and fill it in.`);
  return value;
}

const MODELS: Model[] = ["micro", "small", "medium", "high"];

export function loadConfig() {
  const model = (process.env.OUTPOST_MODEL?.trim() || "small") as Model;
  if (!MODELS.includes(model)) throw new Error(`OUTPOST_MODEL must be one of ${MODELS.join(", ")}`);
  const apiKey = required("AI_GATEWAY_KEY");
  if (!apiKey.startsWith("air_")) console.warn("Warning: AI_GATEWAY_KEY does not start with air_.");
  return {
    gatewayUrl: process.env.AI_GATEWAY_URL?.trim() || "https://ai-router.vitragsearch.online",
    apiKey,
    /** The one folder the agent may touch. Must exist. */
    allowedRoot: required("OUTPOST_ALLOWED_ROOT"),
    model,
    maxSteps: Number(process.env.OUTPOST_MAX_STEPS ?? 8),
    /** Ask in the terminal before any tool that changes files. */
    askBeforeWrites: (process.env.OUTPOST_ASK_BEFORE_WRITES ?? "true") !== "false",
    auditLog: path.join(spikeDir, "logs", "audit.jsonl"),
  };
}
