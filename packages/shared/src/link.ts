/**
 * Messages between the central gateway and an agent, over one WebSocket that
 * the agent opens (it listens on no port), with mutual TLS: the agent's
 * certificate comes from the gateway's private CA at enrolment. Both sides
 * validate every frame with these schemas; each request handler validates
 * its own params.
 *
 * Only these fixed message types exist: there is no "run this command"
 * message. The agent decides what its tools may do; the gateway only starts
 * tasks, passes answers along and asks for information.
 *
 * The AI key stays on the gateway: the agent asks it to call the AI for a
 * running task (`ai_call`), and the gateway answers with the AI's reply
 * (`ai_result`). The agent treats that reply as untrusted, as it always did.
 *
 * Frames: the agent opens with `hello`, the gateway answers `welcome`. After
 * that every message travels in a numbered `msg` frame that also acknowledges
 * what was received; `ack` frames acknowledge without a message. After a short
 * drop, both sides resend what the other has not acknowledged and running
 * instructions go on (see LinkPeer).
 */
import { z } from "zod";
import type { ApprovalPreview, GatewayStatus, ModelName, ReplyProof, ServerMessage } from "./index.js";
import { MAX_MODES, PERMISSION_MODES } from "./modes.js";

export const AGENT_LINK_PATH = "/agent";
/** Where an agent with an enrolment code asks for its certificate (same port, no client certificate). */
export const AGENT_ENROL_PATH = "/enrol";
/** Big enough for a conversation's history; far below anything that would hurt. */
export const MAX_LINK_MESSAGE_BYTES = 16 * 1024 * 1024;

const Mode = z.enum(PERMISSION_MODES);

/** A workspace as the gateway stores it. The agent checks every field against its own limits. */
export const WorkspaceDef = z.object({
  id: z.number().int().positive(),
  name: z.string(),
  path: z.string(),
  mode: z.enum(["read", "write"]),
  writeExtensions: z.array(z.string()).nullable(),
  mcpServers: z.array(z.string()),
  maxMode: z.enum(MAX_MODES),
  /** Commands allowed here, and the sites they may reach (HTTPS only). */
  commands: z.boolean().default(false),
  commandHosts: z.array(z.string()).default([]),
  /** Steps, tokens and minutes per task; null: the defaults. */
  taskLimits: z.object({ steps: z.number(), tokens: z.number(), minutes: z.number() }).nullable().default(null),
  archived: z.boolean(),
});
export type WorkspaceDef = z.infer<typeof WorkspaceDef>;

/** A conversation's permission mode, with the workspace's limit; the agent applies it to every change. */
export const ModeState = z.object({
  mode: Mode,
  autoUntil: z.string().nullable(),
  autoReturn: Mode.nullable(),
  max: z.enum(MAX_MODES),
});
export type ModeState = z.infer<typeof ModeState>;

export const APPROVAL_OUTCOMES = ["approved", "rejected", "expired", "stopped"] as const;
export type ApprovalOutcome = (typeof APPROVAL_OUTCOMES)[number];

export const REQUEST_METHODS = [
  "info",
  "check_workspace",
  "files_list",
  "files_read",
  "tool_catalog",
  "undo",
  // Passkeys (step 4): the agent keeps the list and checks every signature.
  "passkeys_list",
  "passkey_add",
  "passkey_remove",
  "approve",
  "auto_challenge",
  "auto_grant",
  // Broad access (step 8): the admins' allow / ask / deny rules, kept and checked on the agent.
  "rules_list",
  "rules_challenge",
  "rules_change",
] as const;
export type RequestMethod = (typeof REQUEST_METHODS)[number];

/** One message of the AI conversation (the gateway stores them; the agent sends them to the AI). */
const HistoryMessage = z.object({ role: z.enum(["user", "assistant"]), content: z.string() });

// ---------- passkeys (step 4) ----------

/** What a passkey must sign: a challenge made by the agent, and the credential ids it trusts for the person. */
export type PasskeyChallenge = { challenge: string; credentials: string[] };

const B64Url = (max: number) => z.string().max(max).regex(/^[A-Za-z0-9_-]*$/);

/** A WebAuthn assertion, as the browser's navigator.credentials.get() gives it, base64url. */
export const PasskeyAssertion = z.object({
  id: B64Url(1_400).min(1),
  clientDataJSON: B64Url(4_000),
  authenticatorData: B64Url(4_000),
  signature: B64Url(2_000),
});
export type PasskeyAssertion = z.infer<typeof PasskeyAssertion>;

/** A new passkey, proven with a code made on the server: proof = HMAC-SHA256(code, passkeyProofText(...)). */
export const PasskeyRegistration = z.object({
  id: B64Url(1_400).min(1),
  /** SPKI DER, base64. */
  publicKey: z.string().max(2_000).regex(/^[A-Za-z0-9+/=]+$/),
  alg: z.number().int(),
  name: z.string().trim().min(1).max(60),
  proof: B64Url(100).min(1),
});
export type PasskeyRegistration = z.infer<typeof PasskeyRegistration>;

/** What the pairing code is mixed with. The code itself never leaves the browser. */
export const passkeyProofText = (user: string, id: string, publicKey: string, alg: number) => `outpost-passkey\n${user}\n${id}\n${publicKey}\n${alg}`;

/** Normalises a pairing code as typed (case, dashes, spaces). */
export const normalPairCode = (code: string) => code.toUpperCase().replace(/[^0-9A-Z]/g, "");

// ---------- the AI, called by the gateway for the agent ----------

/** One call to the AI gateway's POST /v1/respond, as the agent's loop makes it. */
export const AiCallBody = z.object({
  model: z.string().max(20),
  instructions: z.string().max(400_000).optional(),
  input: z.union([z.string().max(4_000_000), z.array(z.object({ role: z.enum(["user", "assistant"]), content: z.string().max(4_000_000) })).max(2_000)]),
  output_schema: z.record(z.string(), z.unknown()).optional(),
  think: z.boolean().optional(),
  job: z.string().max(120).optional(),
});
export type AiCallBody = z.infer<typeof AiCallBody>;

/** Why an AI call failed, as the AI gateway said it (or the Outpost gateway, for its own refusals). */
export const AiCallError = z.object({ status: z.number().int(), code: z.string().max(100), message: z.string().max(2_000) });
export type AiCallError = z.infer<typeof AiCallError>;

// ---------- gateway -> agent ----------

export const GatewayToAgent = z.discriminatedUnion("type", [
  /** Every workspace, sent on connect and after each change. */
  z.object({ type: z.literal("workspaces"), items: z.array(WorkspaceDef) }),
  z.object({ type: z.literal("request"), id: z.string().max(64), method: z.enum(REQUEST_METHODS), params: z.unknown() }),
  z.object({
    type: z.literal("task_start"),
    taskId: z.string().max(64),
    conversationId: z.string().max(64),
    workspaceId: z.number().int().positive(),
    user: z.string().max(100),
    instruction: z.string().max(10_000),
    model: z.string().max(20),
    history: z.array(HistoryMessage),
    mode: ModeState,
  }),
  /** The conversation's mode changed while the task runs: applies from the next step. */
  z.object({ type: z.literal("task_mode"), taskId: z.string().max(64), mode: ModeState }),
  /** Not approved. Approving goes through the "approve" request, which carries the passkey's signature. */
  z.object({ type: z.literal("task_approval"), taskId: z.string().max(64), requestId: z.string().max(64), outcome: z.enum(["rejected", "expired", "stopped"]) }),
  z.object({ type: z.literal("task_stop"), taskId: z.string().max(64) }),
  /** The AI's reply to an ai_call, or why there is none. `response` is /v1/respond's body. */
  z.object({ type: z.literal("ai_result"), id: z.string().max(64), ok: z.boolean(), response: z.unknown().optional(), error: AiCallError.optional() }),
  /** The AI gateway is busy: the Outpost gateway waits and tries again (the agent tells the person). */
  z.object({ type: z.literal("ai_retry"), id: z.string().max(64), attempt: z.number().int(), waitMs: z.number().int(), code: z.string().max(100) }),
  /** The answer to the agent's renew: a new certificate for its new key. */
  z.object({ type: z.literal("renewed"), id: z.string().max(64), ok: z.boolean(), cert: z.string().max(8_000).optional(), message: z.string().max(500).optional() }),
]);
export type GatewayToAgent = z.infer<typeof GatewayToAgent>;

// ---------- agent -> gateway ----------

/** What a running task reports. Steps and changes go to the conversation as they are. */
export type TaskEvent =
  | { kind: "message"; message: Extract<ServerMessage, { type: "step" } | { type: "change" } | { type: "output" } | { type: "progress" }> }
  | {
      kind: "approval";
      requestId: string;
      request: { step: number; tool: string; args: unknown; why: string; preview?: ApprovalPreview };
      undo: { available: boolean; reason?: string };
      /** With signed approvals: what the person's passkey must sign (base64url), and which passkeys may. */
      signing?: PasskeyChallenge;
    }
  | {
      kind: "done";
      status: "finished" | "stopped";
      text: string;
      usage: { input: number; output: number; cached: number };
      /** When the task ran commands: the agent's record of the last one. */
      proof?: ReplyProof;
      /** The conversation so far, to store and send with the next instruction. Absent when nothing ran. */
      history?: { role: "user" | "assistant"; content: string }[];
    };

export const AgentToGateway = z.discriminatedUnion("type", [
  /**
   * Its certificate is getting old: a new one for a new key pair made on the agent. `proof` is the
   * new key's signature over renewProofText(agentId, publicKey), so the key is really held.
   */
  z.object({ type: z.literal("renew"), id: z.string().max(64), publicKey: z.string().max(1_000), proof: z.string().max(400) }),
  /** From agents before 0.6.0, which held the AI key themselves. Ignored: the gateway checks the AI itself. */
  z.object({ type: z.literal("ai_status"), status: z.custom<GatewayStatus>(), keyModels: z.custom<ModelName[] | null>() }),
  /** Call the AI for this running task. The gateway adds the key; the answer is an ai_result with the same id. */
  z.object({ type: z.literal("ai_call"), id: z.string().max(64), taskId: z.string().max(64), body: AiCallBody }),
  /** The task no longer wants that answer (stopped): the gateway cancels the call. */
  z.object({ type: z.literal("ai_cancel"), id: z.string().max(64) }),
  /** ok: result; not ok: an HTTP-like status and a message for the person. */
  z.object({
    type: z.literal("response"),
    id: z.string().max(64),
    ok: z.boolean(),
    result: z.unknown().optional(),
    status: z.number().int().optional(),
    message: z.string().max(2_000).optional(),
  }),
  z.object({ type: z.literal("task_event"), taskId: z.string().max(64), event: z.custom<TaskEvent>((v) => typeof v === "object" && v !== null) }),
]);
export type AgentToGateway = z.infer<typeof AgentToGateway>;

// ---------- frames ----------

const Seq = z.number().int().nonnegative();

export const AgentHello = z.object({
  t: z.literal("hello"),
  version: z.string().max(40),
  /** The session to resume after a drop, and how many of its messages arrived; null for a fresh start. */
  session: z.string().max(64).nullable(),
  received: Seq,
  /** OUTPOST_ALLOWED_ROOT on the agent: becomes the first workspace when the gateway has none. */
  firstWorkspace: z.object({ name: z.string().max(100), path: z.string().max(1024) }).nullable(),
});
export type AgentHello = z.infer<typeof AgentHello>;

/** resumed: unacknowledged messages follow and running instructions go on. Not resumed: start over. */
export const GatewayWelcome = z.object({ t: z.literal("welcome"), session: z.string().max(64), resumed: z.boolean(), received: Seq });

const ack = z.object({ t: z.literal("ack"), ack: Seq });

export const AgentFrame = z.discriminatedUnion("t", [AgentHello, ack, z.object({ t: z.literal("msg"), seq: Seq, ack: Seq, msg: AgentToGateway })]);
export type AgentFrame = z.infer<typeof AgentFrame>;
export const GatewayFrame = z.discriminatedUnion("t", [GatewayWelcome, ack, z.object({ t: z.literal("msg"), seq: Seq, ack: Seq, msg: GatewayToAgent })]);
export type GatewayFrame = z.infer<typeof GatewayFrame>;

// ---------- enrolment ----------

/** What the admin page hands out: where the gateway is, the one-time code, and its CA's fingerprint to trust. */
export type EnrolmentCode = { url: string; code: string; ca: string; mode?: LinkMode };

/**
 * How an agent reaches the gateway. tls: mutual TLS straight to the gateway's own port.
 * sealed: an ordinary WebSocket that may pass any HTTPS proxy, secured inside (see seal.ts).
 */
export const LINK_MODES = ["tls", "sealed"] as const;
export type LinkMode = (typeof LINK_MODES)[number];

/** wss:// anywhere; ws:// only to this machine (a local gateway, sealed link). */
export const linkUrlAllowed = (url: string, mode: LinkMode) => {
  try {
    const u = new URL(url);
    if (u.protocol === "wss:") return true;
    return mode === "sealed" && u.protocol === "ws:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch {
    return false;
  }
};

const ENROL_PREFIX = "outpost1.";

export function encodeEnrolment(e: EnrolmentCode): string {
  const json = JSON.stringify({ u: e.url, c: e.code, f: e.ca, ...(e.mode && e.mode !== "tls" ? { m: e.mode } : {}) });
  return ENROL_PREFIX + btoa(json).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeEnrolment(text: string): EnrolmentCode | null {
  const t = text.trim();
  if (!t.startsWith(ENROL_PREFIX) || t.length > 1_000) return null;
  try {
    const raw = JSON.parse(atob(t.slice(ENROL_PREFIX.length).replace(/-/g, "+").replace(/_/g, "/")));
    const parsed = z
      .object({ u: z.string().max(300), c: z.string().min(20).max(100), f: z.string().regex(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/), m: z.enum(LINK_MODES).optional() })
      .safeParse(raw);
    if (!parsed.success) return null;
    const mode = parsed.data.m ?? "tls";
    if (!linkUrlAllowed(parsed.data.u, mode)) return null;
    return { url: parsed.data.u, code: parsed.data.c, ca: parsed.data.f, mode };
  } catch {
    return null;
  }
}

export const EnrolRequest = z.object({
  code: z.string().min(20).max(100),
  /** The agent's new public key (SPKI PEM, P-256); the private key never leaves the server. */
  publicKey: z.string().max(1_000),
  /** Signature by that key over enrolProofText(code, publicKey). */
  proof: z.string().max(400),
});
export type EnrolRequest = z.infer<typeof EnrolRequest>;
export type EnrolResponse = { agentId: string; name: string; cert: string; ca: string; url: string };

export const enrolProofText = (code: string, publicKey: string) => `outpost-enrol\n${code}\n${publicKey}`;
export const renewProofText = (agentId: string, publicKey: string) => `outpost-renew\n${agentId}\n${publicKey}`;
