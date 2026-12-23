/**
 * The agent's settings, from the repo root .env and the environment. The agent
 * holds everything that touches this server: the AI key, the workspace roots,
 * the tools, the snapshots for undo and its own audit log.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_TASK_LIMITS, type Model } from "@outpost/agent";
import { linkUrlAllowed } from "@outpost/shared";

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
  // The scope: what the agent may reach (step 8: broad access). On a Linux server the whole
  // system ("/") unless the settings narrow it; working folders (workspaces) are anywhere inside.
  // OUTPOST_WORKSPACE_ROOTS is the older name for a narrowed scope.
  const listed = (name: string) =>
    (env[name] ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((p) => absolute(name, p));
  const workspaceRoots = env.OUTPOST_SCOPE?.trim() ? listed("OUTPOST_SCOPE") : listed("OUTPOST_WORKSPACE_ROOTS");
  if (!workspaceRoots.length) {
    if (firstWorkspace) workspaceRoots.push(firstWorkspace);
    else if (process.platform !== "win32") workspaceRoots.push("/");
    else throw new Error("Missing OUTPOST_SCOPE (or OUTPOST_ALLOWED_ROOT). See .env.example at the repo root.");
  }
  const dataDir = path.join(REPO_ROOT, "data");
  const auditLog = path.resolve(env.OUTPOST_AGENT_AUDIT_LOG?.trim() || path.join(REPO_ROOT, "logs", "agent-audit.jsonl"));
  const dbFile =
    env.OUTPOST_AGENT_DB?.trim() === ":memory:"
      ? ":memory:"
      : path.resolve(env.OUTPOST_AGENT_DB?.trim() || path.join(dataDir, "agent.db"));
  // Git snapshots for undo, one repository per workspace. In the hard floor, like the database.
  const snapshotsDir = path.resolve(env.OUTPOST_SNAPSHOTS_DIR?.trim() || path.join(dbFile === ":memory:" ? dataDir : path.dirname(dbFile), "snapshots"));

  // This agent's private key and certificate, and the gateway's CA. In the hard floor.
  const identityDir = path.resolve(env.OUTPOST_AGENT_IDENTITY_DIR?.trim() || path.join(dbFile === ":memory:" ? dataDir : path.dirname(dbFile), "identity"));
  const gatewayLink = env.OUTPOST_GATEWAY_LINK?.trim() || null;
  const signedSetting = (env.OUTPOST_SIGNED_APPROVALS?.trim() || "off").toLowerCase();
  if (signedSetting !== "required" && signedSetting !== "off") throw new Error('OUTPOST_SIGNED_APPROVALS must be "required" or "off".');
  const signed = signedSetting === "required";
  const approvalOrigins = (env.OUTPOST_APPROVAL_ORIGINS?.trim() || "http://localhost:3000")
    .split(",")
    .map((o) => o.trim().replace(/\/+$/, ""))
    .filter(Boolean);
  for (const o of approvalOrigins) {
    const u = new URL(o);
    if (u.origin !== o) throw new Error(`OUTPOST_APPROVAL_ORIGINS: "${o}" is not an origin (scheme://host[:port]).`);
    if (u.protocol !== "https:" && u.hostname !== "localhost") throw new Error(`OUTPOST_APPROVAL_ORIGINS: "${o}" must use https (passkeys need it, except on localhost).`);
  }
  if (gatewayLink && !linkUrlAllowed(gatewayLink, "sealed")) throw new Error("OUTPOST_GATEWAY_LINK must start with wss:// (ws:// only to localhost, for a sealed link)");

  const localEnrolFile = path.resolve(env.OUTPOST_AGENT_ENROL_FILE?.trim() || path.join(dataDir, "agent-enrol"));
  const floor = [
    REPO_ROOT,
    dataDir,
    ...(dbFile === ":memory:" ? [] : [dbFile, path.dirname(dbFile)]),
    snapshotsDir,
    identityDir,
    path.dirname(auditLog),
    envFile,
    localEnrolFile,
    // The PowerShell installer's places (install-agent.ps1), and launchd's on macOS.
    ...(process.platform === "win32" ? [path.join(env.ProgramFiles ?? "C:\\Program Files", "Outpost"), path.join(env.ProgramData ?? "C:\\ProgramData", "Outpost")] : []),
    ...(process.platform === "darwin" ? ["/Library/LaunchDaemons/online.outpost.agent.plist"] : []),
    ...(process.platform === "win32" ? [] : ["/etc/outpost", "/opt/outpost", "/var/lib/outpost", "/var/log/outpost", "/etc/systemd/system/outpost.service", "/etc/systemd/system/outpost-agent.service", "/etc/systemd/system/outpost-agent.service.d", "/usr/local/sbin/outpost-admin", "/usr/local/sbin/outpost-agent", "/etc/systemd/system/outpost.service.d"]),
    ...listed("OUTPOST_FLOOR"),
  ].map((p) => path.resolve(p));
  // The shell tool: bash on the server, under the rules. "off" turns it off.
  const shellSetting = env.OUTPOST_SHELL?.trim() || "auto";
  const systemSnapshots = env.OUTPOST_SYSTEM_SNAPSHOTS !== undefined ? listed("OUTPOST_SYSTEM_SNAPSHOTS") : process.platform === "win32" ? [] : [process.platform === "darwin" ? "/private/etc" : "/etc"];

  return {
    /**
     * A key left in a server's own settings by an older install: never used (the Outpost gateway calls the AI
     * with its own key). On the laptop the repo's .env is shared with the gateway, so a key there is expected.
     */
    staleAiKey: !!env.AI_GATEWAY_KEY?.trim() && !!env.OUTPOST_ENV_FILE,
    /** The scope: folders the agent may reach ("/" on a server). Working folders are inside. */
    workspaceRoots,
    firstWorkspace,
    /** Outpost's own files and folders: never touched by the AI's tools. */
    floor: [...new Set(floor)],
    /** Secret paths (keys, .env...) the AI may read and change anyway. Everything it reads goes to the AI gateway. */
    secretsAllowed: listed("OUTPOST_SECRETS_ALLOW"),
    /** The shell tool's shell: "auto" (bash, or Windows PowerShell on Windows), "bash", "off", or a full path. */
    shell: shellSetting,
    /** HOME for commands the shell tool runs. */
    commandHome: env.OUTPOST_COMMAND_HOME?.trim() || (process.platform === "win32" ? (env.USERPROFILE ?? "C:\\") : process.platform === "darwin" ? "/var/root" : "/root"),
    /** System folders kept in undo snapshots too (default /etc on Linux), so changes there can be undone. */
    systemSnapshots,
    /** The most a workspace's task limits may be (set per workspace on the admin page). */
    taskLimitCaps: {
      steps: positive(env, "OUTPOST_TASK_MAX_STEPS", MAX_TASK_LIMITS.steps),
      tokens: positive(env, "OUTPOST_TASK_MAX_TOKENS", MAX_TASK_LIMITS.tokens),
      minutes: positive(env, "OUTPOST_TASK_MAX_MINUTES", MAX_TASK_LIMITS.minutes),
    },
    /** Set by an older .env: no longer used (limits are per workspace). */
    oldMaxSteps: env.OUTPOST_MAX_STEPS !== undefined,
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
    /** Overrides the gateway address saved at enrolment. */
    gatewayLink,
    identityDir,
    /** An enrolment code given in the environment (used once, when not enrolled yet). */
    enrolCode: env.OUTPOST_ENROL?.trim() || null,
    /** Where a gateway on this machine leaves a code for a local agent. */
    localEnrolFile,
    /** Get a new certificate when the current one has less than this left. */
    renewBeforeHours: Number(env.OUTPOST_RENEW_BEFORE_HOURS ?? 10 * 24),
    /** How long running instructions wait for the gateway to come back after a drop. */
    linkGraceMs: Number(env.OUTPOST_LINK_GRACE_MS ?? 30_000),
    /** How often the agent pings the gateway; no answer, and it reconnects. */
    linkHeartbeatMs: Number(env.OUTPOST_LINK_HEARTBEAT_MS ?? 15_000),
    /**
     * "off" (default): approving is a click in the browser; the gateway's word is enough.
     * "required": changes waiting for approval, Auto and loosening rules need a passkey this server trusts.
     */
    signedApprovals: signed,
    /** The pages (origins) passkey signatures may come from: where people use Outpost in a browser. */
    approvalOrigins,
    /** How long a code from `pnpm passkey-code` works. */
    pairMinutes: 15,
    /**
     * The sandbox for commands: "auto" (bubblewrap on Linux when it is installed and works,
     * otherwise commands are off), "bwrap" (required: refuse to start without it), "off",
     * or "none" (no sandbox at all: for development on a laptop only).
     */
    commandSandbox: commandSandbox(env.OUTPOST_COMMAND_SANDBOX),
    /** Sites a workspace may let commands reach (HTTPS only). ".example.org" also allows its subdomains. */
    commandHosts: (env.OUTPOST_COMMAND_HOSTS ?? "pypi.org,files.pythonhosted.org")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    /** The longest one command may run. */
    commandMaxSeconds: Number(env.OUTPOST_COMMAND_MAX_SECONDS ?? 600),
    /** Instructions running at once on this server. */
    maxTasks: Number(env.OUTPOST_AGENT_MAX_TASKS ?? 4),
    /** Waits between reconnect attempts: 1 s, doubling up to this. */
    maxReconnectMs: Number(env.OUTPOST_RECONNECT_MAX_MS ?? 30_000),
  };
}

function positive(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} must be a whole number above 0 (got "${raw}").`);
  return n;
}

function commandSandbox(raw: string | undefined): "auto" | "bwrap" | "none" | "off" {
  const v = (raw?.trim() || "auto").toLowerCase();
  if (v === "auto" || v === "bwrap" || v === "none" || v === "off") return v;
  throw new Error(`OUTPOST_COMMAND_SANDBOX must be auto, bwrap, none or off (got "${raw}").`);
}

export const CONFIG = Symbol("CONFIG");
