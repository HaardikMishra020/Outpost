/**
 * Messages between the central gateway and an agent, over one WebSocket that
 * the agent opens (it listens on no port). Both sides validate the envelope
 * with these schemas; each request handler validates its own params.
 *
 * Only these fixed message types exist: there is no "run this command"
 * message. The agent decides what its tools may do; the gateway only starts
 * tasks, passes answers along and asks for information.
 */
import { z } from "zod";
import type { ApprovalPreview, GatewayStatus, ModelName, ServerMessage } from "./index.js";
import { MAX_MODES, PERMISSION_MODES } from "./modes.js";

export const AGENT_LINK_PATH = "/agent";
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

export const REQUEST_METHODS = ["info", "check_workspace", "files_list", "files_read", "tool_catalog", "undo"] as const;
export type RequestMethod = (typeof REQUEST_METHODS)[number];

/** One message of the AI conversation (the gateway stores them; the agent sends them to the AI). */
const HistoryMessage = z.object({ role: z.enum(["user", "assistant"]), content: z.string() });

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
  z.object({ type: z.literal("task_approval"), taskId: z.string().max(64), requestId: z.string().max(64), outcome: z.enum(APPROVAL_OUTCOMES) }),
  z.object({ type: z.literal("task_stop"), taskId: z.string().max(64) }),
]);
export type GatewayToAgent = z.infer<typeof GatewayToAgent>;

// ---------- agent -> gateway ----------

/** What a running task reports. Steps and changes go to the conversation as they are. */
export type TaskEvent =
  | { kind: "message"; message: Extract<ServerMessage, { type: "step" } | { type: "change" }> }
  | {
      kind: "approval";
      requestId: string;
      request: { step: number; tool: string; args: unknown; why: string; preview?: ApprovalPreview };
      undo: { available: boolean; reason?: string };
    }
  | {
      kind: "done";
      status: "finished" | "stopped";
      text: string;
      usage: { input: number; output: number; cached: number };
      /** The conversation so far, to store and send with the next instruction. Absent when nothing ran. */
      history?: { role: "user" | "assistant"; content: string }[];
    };

export const AgentToGateway = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("hello"),
    version: z.string().max(40),
    /** OUTPOST_ALLOWED_ROOT on the agent: becomes the first workspace when the gateway has none. */
    firstWorkspace: z.object({ name: z.string().max(100), path: z.string().max(1024) }).nullable(),
  }),
  z.object({ type: z.literal("ai_status"), status: z.custom<GatewayStatus>(), keyModels: z.custom<ModelName[] | null>() }),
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
