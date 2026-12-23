/**
 * Server settings, from the repo root .env (shared with the spike) and the environment.
 * Everything that differs between the laptop and a server lives here.
 */
import fs from "node:fs";
import path from "node:path";
import { AGENT_LINK_PATH, LINK_MODES, linkUrlAllowed, type LinkMode } from "@outpost/shared";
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
  // How agents reach us. tls: mutual TLS on our own agent port. sealed: a WebSocket at /agent on
  // the main port, through any HTTPS proxy, secured inside the WebSocket (@outpost/shared/seal).
  const linkMode = (env.OUTPOST_AGENT_LINK?.trim() || "tls") as LinkMode;
  if (!LINK_MODES.includes(linkMode)) throw new Error(`OUTPOST_AGENT_LINK must be one of ${LINK_MODES.join(", ")}`);
  // Agents dial in here, with mutual TLS (tls mode only). Local only by default.
  const agentHost = env.OUTPOST_AGENT_HOST?.trim() || "127.0.0.1";
  const agentPort = Number(env.OUTPOST_AGENT_PORT ?? 3001);
  if (linkMode === "tls" && agentPort === port) throw new Error("OUTPOST_AGENT_PORT must differ from OUTPOST_PORT.");
  // The address agents use, as written into enrolment codes and the gateway's certificate.
  // Sealed: by default the page's own address (first public origin), with wss:// and /agent.
  const pageUrl = new URL(publicOrigins[0] ?? `http://localhost:${port}`);
  const defaultAgentUrl =
    linkMode === "sealed"
      ? `${pageUrl.protocol === "https:" ? "wss:" : "ws:"}//${pageUrl.host}${AGENT_LINK_PATH}`
      : `wss://localhost:${agentPort}${AGENT_LINK_PATH}`;
  const agentUrl = new URL(env.OUTPOST_AGENT_PUBLIC_URL?.trim() || defaultAgentUrl);
  if (!linkUrlAllowed(agentUrl.toString(), linkMode)) {
    throw new Error("OUTPOST_AGENT_PUBLIC_URL must start with wss:// (ws:// only to localhost, with OUTPOST_AGENT_LINK=sealed)");
  }
  if (linkMode === "sealed" && agentUrl.pathname !== AGENT_LINK_PATH) throw new Error(`OUTPOST_AGENT_PUBLIC_URL must end in ${AGENT_LINK_PATH} with the sealed link.`);
  // Proxies whose X-Forwarded-For is believed (OUTPOST_TRUST_PROXY). In Docker the proxy comes
  // from the bridge network, so add its range, e.g. 172.16.0.0/12.
  const trustedProxies = ["127.0.0.1", "::1", ...(env.OUTPOST_TRUSTED_PROXIES ?? "").split(",").map((s) => s.trim()).filter(Boolean)];
  const dataDir = dbFile === ":memory:" ? path.join(REPO_ROOT, "data") : path.dirname(dbFile);
  // The private certificate authority's key. Outside every workspace, like the database.
  const caDir = outside("OUTPOST_CA_DIR", path.resolve(env.OUTPOST_CA_DIR?.trim() || path.join(dataDir, "ca")));
  const hours = (name: string, fallback: number) => {
    const v = Number(env[name] ?? fallback);
    if (!Number.isFinite(v) || v <= 0) throw new Error(`${name} must be a positive number of hours.`);
    return v;
  };

  const maxRetentionDays = Number(env.OUTPOST_MAX_RETENTION_DAYS ?? 30);
  if (!Number.isInteger(maxRetentionDays) || maxRetentionDays < 1) throw new Error("OUTPOST_MAX_RETENTION_DAYS must be a whole number of days, 1 or more.");

  return {
    host,
    port,
    model,
    /** The AI gateway. Its key stays here: agents ask this gateway to call the AI for them. */
    aiUrl: env.AI_GATEWAY_URL?.trim() || "https://ai-router.vitragsearch.online",
    /** Empty: no AI until it is set (the admin page and the chat say so). */
    aiKey: env.AI_GATEWAY_KEY?.trim() || "",
    /** AI calls one server may have going at once. */
    aiCallsPerAgent: Number(env.OUTPOST_AI_CALLS_PER_AGENT ?? 4),
    linkMode,
    agentHost,
    agentPort,
    agentUrl: agentUrl.toString().replace(/\/$/, ""),
    agentHostname: agentUrl.hostname.replace(/^\[|\]$/g, ""),
    caDir,
    /** How long an agent's certificate lasts; it renews itself well before. */
    agentCertHours: hours("OUTPOST_AGENT_CERT_HOURS", 30 * 24),
    /** How long an enrolment code can be used. */
    enrolMinutes: Number(env.OUTPOST_ENROL_MINUTES ?? 60),
    /**
     * With the agent listener on this machine only and no server enrolled, a code for "this
     * computer" is written here (readable by this user only), so a local agent enrols by itself.
     */
    localEnrolFile: path.resolve(env.OUTPOST_AGENT_ENROL_FILE?.trim() || path.join(dataDir, "agent-enrol")),
    /** How long a dropped agent may take to come back before its running instructions stop. */
    linkGraceMs: Number(env.OUTPOST_LINK_GRACE_MS ?? 30_000),
    /** How often the gateway pings the agent; one that misses a ping is dropped. */
    linkHeartbeatMs: Number(env.OUTPOST_LINK_HEARTBEAT_MS ?? 15_000),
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
    /** Addresses (or CIDR ranges) a proxy's X-Forwarded-For is believed from, when trustProxy is on. */
    trustedProxies,
    /** Every account must turn on 2FA before it can do anything else (the server install sets this). */
    requireTwoFactor: (env.OUTPOST_REQUIRE_2FA ?? "false").trim() === "true",
    sessionHours: Number(env.OUTPOST_SESSION_HOURS ?? 8),
    approvalSeconds: Number(env.OUTPOST_APPROVAL_SECONDS ?? 300),
    /** How often the server pings browser sockets; one that misses a ping is closed. */
    wsHeartbeatMs: Number(env.OUTPOST_WS_HEARTBEAT_MS ?? 30_000),
    allowedOrigins: new Set([...localOrigins, ...publicOrigins]),
    auditLog,
    webDir: path.resolve(env.OUTPOST_WEB_DIR?.trim() || path.join(REPO_ROOT, "apps", "web", "out")),
    /** The address people open Outpost at: the first public origin, else this machine. Written into install-agent.sh. */
    publicOrigin: publicOrigins[0] ?? `http://localhost:${port}`,
    /** The prebuilt agent bundles and their manifest (deploy/build-agent-bundles.sh), handed out to servers. */
    bundleDir: path.resolve(env.OUTPOST_BUNDLE_DIR?.trim() || path.join(REPO_ROOT, "dist-bundles")),
    /** The one-line installer's template. */
    installScript: path.join(REPO_ROOT, "deploy", "install-agent.sh"),
    installScriptWindows: path.join(REPO_ROOT, "deploy", "install-agent.ps1"),
  };
}

export const CONFIG = Symbol("CONFIG");
