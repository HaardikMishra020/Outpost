/**
 * Server settings, from the repo root .env (shared with the spike) and the environment.
 * Everything that differs between the laptop and a server lives here.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Model } from "@outpost/agent";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

const MODELS: Model[] = ["micro", "small", "medium", "high"];

export type ServerConfig = ReturnType<typeof loadConfig>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env) {
  const envFile = env.OUTPOST_ENV_FILE ?? path.join(REPO_ROOT, ".env");
  if (env === process.env && fs.existsSync(envFile)) process.loadEnvFile(envFile);

  const required = (name: string) => {
    const v = env[name]?.trim();
    if (!v) throw new Error(`Missing ${name}. See .env.example at the repo root.`);
    return v;
  };

  const host = env.OUTPOST_HOST?.trim() || "127.0.0.1";
  const port = Number(env.OUTPOST_PORT ?? 3000);
  const model = (env.OUTPOST_MODEL?.trim() || "small") as Model;
  if (!MODELS.includes(model)) throw new Error(`OUTPOST_MODEL must be one of ${MODELS.join(", ")}`);

  // The browser must come from one of these origins (login POST and WebSocket).
  const localOrigins = [`http://${host}:${port}`, `http://localhost:${port}`, `http://127.0.0.1:${port}`];
  const publicOrigins = (env.OUTPOST_PUBLIC_ORIGINS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const allowedRoot = path.resolve(required("OUTPOST_ALLOWED_ROOT"));
  const auditLog = path.resolve(env.OUTPOST_AUDIT_LOG?.trim() || path.join(REPO_ROOT, "logs", "audit.jsonl"));
  const rel = path.relative(allowedRoot, auditLog);
  if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
    throw new Error("OUTPOST_AUDIT_LOG must be outside OUTPOST_ALLOWED_ROOT, so the agent cannot touch it.");
  }

  return {
    host,
    port,
    gatewayUrl: env.AI_GATEWAY_URL?.trim() || "https://ai-router.vitragsearch.online",
    apiKey: required("AI_GATEWAY_KEY"),
    allowedRoot,
    model,
    maxSteps: Number(env.OUTPOST_MAX_STEPS ?? 8),
    username: required("OUTPOST_USERNAME"),
    passwordHash: required("OUTPOST_PASSWORD_HASH"),
    /** Secure cookies need HTTPS; on plain http://localhost turn this off. */
    cookieSecure: (env.OUTPOST_COOKIE_SECURE ?? (host === "127.0.0.1" || host === "localhost" ? "false" : "true")) === "true",
    sessionHours: Number(env.OUTPOST_SESSION_HOURS ?? 8),
    approvalSeconds: Number(env.OUTPOST_APPROVAL_SECONDS ?? 300),
    /** How often the server pings browser sockets; one that misses a ping is closed. */
    wsHeartbeatMs: Number(env.OUTPOST_WS_HEARTBEAT_MS ?? 30_000),
    /** Offer the Filesystem MCP server's tools (read, write, edit, move ...) through the bridge. */
    mcpFilesystem: (env.OUTPOST_MCP_FILESYSTEM ?? "true") !== "false",
    /** File types the agent may create or change, e.g. "txt,md,csv". */
    writeExtensions: (env.OUTPOST_WRITE_EXTENSIONS ?? "")
      .split(",")
      .map((s) => s.trim().replace(/^\./, "").toLowerCase())
      .filter(Boolean),
    allowedOrigins: new Set([...localOrigins, ...publicOrigins]),
    auditLog,
    webDir: path.resolve(env.OUTPOST_WEB_DIR?.trim() || path.join(REPO_ROOT, "apps", "web", "out")),
  };
}

export const CONFIG = Symbol("CONFIG");
