/**
 * The agent's settings, from the repo root .env and the environment. The agent
 * holds everything that touches this server: the AI key, the workspace roots,
 * the tools, the snapshots for undo and its own audit log.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Model } from "@outpost/agent";
import { AGENT_LINK_PATH } from "@outpost/shared";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

export type AgentConfig = ReturnType<typeof loadConfig>;
/** The name the moved services know it by. */
export type ServerConfig = AgentConfig;

export function loadConfig(env: NodeJS.ProcessEnv = process.env) {
  const envFile = env.OUTPOST_ENV_FILE ?? path.join(REPO_ROOT, ".env");
  if (env === process.env && fs.existsSync(envFile)) process.loadEnvFile(envFile);

  const required = (name: string) => {
    const v = env[name]?.trim();
    if (!v) throw new Error(`Missing ${name}. See .env.example at the repo root.`);
    return v;
  };
  const absolute = (name: string, p: string) => {
    if (!path.isAbsolute(p)) throw new Error(`${name} must be an absolute path: ${p}`);
    return path.resolve(p);
  };

  // Offered to the gateway as the first workspace when it has none yet.
  const firstWorkspace = env.OUTPOST_ALLOWED_ROOT?.trim() ? absolute("OUTPOST_ALLOWED_ROOT", env.OUTPOST_ALLOWED_ROOT.trim()) : null;
  // The outer limit: every workspace must be one of these folders or inside one. Only this file can widen it.
  const workspaceRoots = (env.OUTPOST_WORKSPACE_ROOTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((p) => absolute("OUTPOST_WORKSPACE_ROOTS", p));
  if (!workspaceRoots.length) {
    if (!firstWorkspace) throw new Error("Missing OUTPOST_WORKSPACE_ROOTS (or OUTPOST_ALLOWED_ROOT). See .env.example at the repo root.");
    workspaceRoots.push(firstWorkspace);
  }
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
  const dataDir = path.join(REPO_ROOT, "data");
  const auditLog = outside("OUTPOST_AGENT_AUDIT_LOG", path.resolve(env.OUTPOST_AGENT_AUDIT_LOG?.trim() || path.join(REPO_ROOT, "logs", "agent-audit.jsonl")));
  const dbFile =
    env.OUTPOST_AGENT_DB?.trim() === ":memory:"
      ? ":memory:"
      : outside("OUTPOST_AGENT_DB", path.resolve(env.OUTPOST_AGENT_DB?.trim() || path.join(dataDir, "agent.db")));
  // Git snapshots for undo, one repository per workspace. Outside every workspace, like the database.
  const snapshotsDir = outside(
    "OUTPOST_SNAPSHOTS_DIR",
    path.resolve(env.OUTPOST_SNAPSHOTS_DIR?.trim() || path.join(dbFile === ":memory:" ? dataDir : path.dirname(dbFile), "snapshots")),
  );

  // Where the gateway listens for agents. Its token comes from the environment, or (on one
  // machine) from the file the gateway writes on its first start.
  const gatewayLink = env.OUTPOST_GATEWAY_LINK?.trim() || `ws://127.0.0.1:${Number(env.OUTPOST_AGENT_PORT ?? 3001)}${AGENT_LINK_PATH}`;
  const tokenFile = path.resolve(env.OUTPOST_AGENT_TOKEN_FILE?.trim() || path.join(dataDir, "agent-token"));

  return {
    gatewayUrl: env.AI_GATEWAY_URL?.trim() || "https://ai-router.vitragsearch.online",
    apiKey: required("AI_GATEWAY_KEY"),
    workspaceRoots,
    firstWorkspace,
    maxSteps: Number(env.OUTPOST_MAX_STEPS ?? 8),
    dbFile,
    snapshotsDir,
    auditLog,
    /** Extra MCP servers and their tool policies. Missing file: none. */
    mcpConfig: path.resolve(env.OUTPOST_MCP_CONFIG?.trim() || path.join(REPO_ROOT, "mcp.json")),
    /** Offer the Filesystem MCP server's tools (read, write, edit, move ...) through the bridge. */
    mcpFilesystem: (env.OUTPOST_MCP_FILESYSTEM ?? "true") !== "false",
    /** File types the agent may create or change, e.g. "txt,md,csv". */
    writeExtensions: (env.OUTPOST_WRITE_EXTENSIONS ?? "")
      .split(",")
      .map((s) => s.trim().replace(/^\./, "").toLowerCase())
      .filter(Boolean),
    gatewayLink,
    /** The shared secret for the link (until step 3 brings mutual TLS). */
    agentToken: env.OUTPOST_AGENT_TOKEN?.trim() || null,
    tokenFile,
    /** Waits between reconnect attempts: 1 s, doubling up to this. */
    maxReconnectMs: Number(env.OUTPOST_RECONNECT_MAX_MS ?? 30_000),
  };
}

export const CONFIG = Symbol("CONFIG");

/** The link token: the environment's, else the gateway's file on this machine. */
export function readToken(cfg: Pick<AgentConfig, "agentToken" | "tokenFile">): string | null {
  if (cfg.agentToken) return cfg.agentToken;
  try {
    return fs.readFileSync(cfg.tokenFile, "utf8").trim() || null;
  } catch {
    return null;
  }
}
