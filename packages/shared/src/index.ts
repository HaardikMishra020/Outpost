/**
 * Messages between the browser and the Outpost server, over one WebSocket.
 * Both sides validate with these schemas; the server never trusts the browser's shape.
 */
import { z } from "zod";

export const WS_PATH = "/ws";
export const MAX_INSTRUCTION_LENGTH = 4_000;

// ---------- browser -> server ----------

export const MODEL_NAMES = ["micro", "small", "medium", "high"] as const;
export type ModelName = (typeof MODEL_NAMES)[number];
const ModelField = z.enum(MODEL_NAMES);
const ConversationId = z.string().uuid();

export const ClientMessage = z.discriminatedUnion("type", [
  /** Runs in the open conversation; with none open, starts a new one (with this model, if given). */
  z.object({ type: z.literal("instruction"), text: z.string().trim().min(1).max(MAX_INSTRUCTION_LENGTH), model: ModelField.optional() }),
  z.object({ type: z.literal("approval"), id: z.string().min(1).max(64), approved: z.boolean() }),
  z.object({ type: z.literal("stop") }),
  /** Show a saved conversation in this tab. */
  z.object({ type: z.literal("open"), id: ConversationId }),
  /** Leave the open conversation; the next instruction starts a new one. */
  z.object({ type: z.literal("new") }),
  /** Change the model of the open conversation (from the next instruction on). */
  z.object({ type: z.literal("set_model"), model: ModelField }),
]);
export type ClientMessage = z.infer<typeof ClientMessage>;

// ---------- server -> browser ----------

/** One line in the live step log. */
export type StepKind = "thinking" | "tool_call" | "tool_ok" | "tool_error" | "blocked" | "invalid_reply" | "retry";

export type Step = {
  kind: StepKind;
  step: number;
  tool?: string;
  /** Short human text for the log. */
  text: string;
  at: string;
};

export type ApprovalPreview = {
  action: string;
  target: string;
  warning?: string;
  /** The exact change: a unified diff, or the content to be written. */
  detail?: string;
};

export type GatewayStatus = {
  ok: boolean;
  usable: boolean;
  reason?: string | null;
  checkedAt: string;
};

export type TokenUsage = { input: number; output: number; cached: number };

export type Role = "admin" | "user";

export type ConversationSummary = {
  id: string;
  title: string;
  model: string;
  createdAt: string;
  updatedAt: string;
  busy: boolean;
  tokens: TokenUsage;
};

export type ModelChoice = { allowed: string[]; default: string };

export type ServerMessage =
  | { type: "hello"; user: string; role: Role; root: string; models: ModelChoice; gateway: GatewayStatus | null }
  /** The user's saved conversations, newest first. Sent on connect and whenever one changes. */
  | { type: "conversation_list"; items: ConversationSummary[] }
  /** The conversation this tab shows (null: none yet). The timeline is replayed right after it. */
  | { type: "conversation"; conversation: ConversationSummary | null }
  | { type: "busy"; busy: boolean }
  | { type: "user_message"; text: string; at: string }
  | { type: "step"; step: Step }
  | {
      type: "approval_request";
      id: string;
      tool: string;
      args: unknown;
      why: string;
      preview?: ApprovalPreview;
      expiresAt: string;
    }
  | { type: "approval_closed"; id: string; outcome: "approved" | "rejected" | "expired" | "stopped" }
  | { type: "reply"; status: "finished" | "stopped"; text: string; at: string; usage?: TokenUsage }
  | { type: "gateway"; status: GatewayStatus }
  | { type: "error"; message: string };
