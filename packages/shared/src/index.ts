/**
 * Messages between the browser and the Outpost server, over one WebSocket.
 * Both sides validate with these schemas; the server never trusts the browser's shape.
 */
import { z } from "zod";

export const WS_PATH = "/ws";
export const MAX_INSTRUCTION_LENGTH = 4_000;

// ---------- browser -> server ----------

export const ClientMessage = z.discriminatedUnion("type", [
  z.object({ type: z.literal("instruction"), text: z.string().trim().min(1).max(MAX_INSTRUCTION_LENGTH) }),
  z.object({ type: z.literal("approval"), id: z.string().min(1).max(64), approved: z.boolean() }),
  z.object({ type: z.literal("stop") }),
  z.object({ type: z.literal("reset") }),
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

export type ServerMessage =
  | { type: "hello"; user: string; root: string; model: string; gateway: GatewayStatus | null }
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
  | { type: "reply"; status: "finished" | "stopped"; text: string; at: string }
  | { type: "gateway"; status: GatewayStatus }
  | { type: "reset_done" }
  | { type: "error"; message: string };
