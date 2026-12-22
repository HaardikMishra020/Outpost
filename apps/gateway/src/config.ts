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

  const absolute = (name: string, p: string) => {
    if (!path.isAbsolute(p)) throw new Error(`${name} must be an absolute path: ${p}`);
    return path.resolve(p);
  };
  // The workspace roots belong to the agent. When the agent runs on this machine with the
  // same .env, the gateway's own files must still be outside them.
  const workspaceRoots = [...(env.OUTPOST_WORKSPACE_ROOTS ?? "").split(","), env.OUTPOST_ALLOWED_ROOT ?? ""]
    .map((s) => s.trim())
    .filter(Boolean)
    .map((p) => absolute("OUTPOST_WORKSPACE_ROOTS", p));
  const inside = (parent: string, child: string) => {
    const rel = path.relative(parent, child);
    return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
  };
  const outside = (name: string, file: string) => {
    if (workspaceRoots.some((r) => inside(r, file))) {
      throw new Error(`${name} must be outside every workspace root (OUTPOST_WORKSPACE_ROOTS / OUTPOST_ALLOWED_ROOT), so the agent cannot touch it.`);
    }
    return file;
  };
  const auditLog = outside("OUTPOST_AUDIT_LOG", path.resolve(env.OUTPOST_AUDIT_LOG?.trim() || path.join(REPO_ROOT, "logs", "audit.jsonl")));
  const dbFile =
    env.OUTPOST_DB?.trim() === ":memory:"
      ? ":memory:"
      : outside("OUTPOST_DB", path.resolve(env.OUTPOST_DB?.trim() || path.join(REPO_ROOT, "data", "outpost.db")));
  // Agents dial in here. Local only by default; step 3 puts mutual TLS in front of it.
  const agentHost = env.OUTPOST_AGENT_HOST?.trim() || "127.0.0.1";
  const agentPort = Number(env.OUTPOST_AGENT_PORT ?? 3001);
  if (agentPort === port) throw new Error("OUTPOST_AGENT_PORT must differ from OUTPOST_PORT.");

  const maxRetentionDays = Number(env.OUTPOST_MAX_RETENTION_DAYS ?? 30);
  if (!Number.isInteger(maxRetentionDays) || maxRetentionDays < 1) throw new Error("OUTPOST_MAX_RETENTION_DAYS must be a whole number of days, 1 or more.");

  return {
    host,
    port,
    model,
    agentHost,
    agentPort,
    /** The agent's shared secret. Unset: generated once into tokenFile, which an agent on this machine reads. */
    agentToken: env.OUTPOST_AGENT_TOKEN?.trim() || null,
    tokenFile: path.resolve(env.OUTPOST_AGENT_TOKEN_FILE?.trim() || path.join(REPO_ROOT, "data", "agent-token")),
    /** How long the gateway waits for the agent to answer a request. */
    agentRequestMs: Number(env.OUTPOST_AGENT_REQUEST_MS ?? 30_000),
    /** Only used to create the first admin when the database has no users yet. */
    firstAdmin: env.OUTPOST_USERNAME?.trim() && env.OUTPOST_PASSWORD_HASH?.trim()
      ? { username: env.OUTPOST_USERNAME.trim(), passwordHash: env.OUTPOST_PASSWORD_HASH.trim() }
      : null,
    dbFile,
    /** The longest the admin page may keep conversations. */
    maxRetentionDays,
    /**
     * Secure cookies need HTTPS. On by default when the page is reached over https (a tunnel
     * or proxy in front) or Outpost listens on a non-local address; off for plain http://localhost.
     */
    cookieSecure:
      (env.OUTPOST_COOKIE_SECURE?.trim() ||
        (publicOrigins.some((o) => o.startsWith("https://")) || !(host === "127.0.0.1" || host === "localhost") ? "true" : "false")) === "true",
    /**
     * Behind a tunnel or proxy on this machine every request comes from 127.0.0.1, so the
     * login limit (per IP) would lock everyone out at once. With this on, the client address
     * is read from X-Forwarded-For, but only when the request itself comes from this machine.
     */
    trustProxy: (env.OUTPOST_TRUST_PROXY ?? "false").trim() === "true",
    sessionHours: Number(env.OUTPOST_SESSION_HOURS ?? 8),
    approvalSeconds: Number(env.OUTPOST_APPROVAL_SECONDS ?? 300),
    /** How often the server pings browser sockets; one that misses a ping is closed. */
    wsHeartbeatMs: Number(env.OUTPOST_WS_HEARTBEAT_MS ?? 30_000),
    allowedOrigins: new Set([...localOrigins, ...publicOrigins]),
    auditLog,
    webDir: path.resolve(env.OUTPOST_WEB_DIR?.trim() || path.join(REPO_ROOT, "apps", "web", "out")),
  };
}

export const CONFIG = Symbol("CONFIG");
