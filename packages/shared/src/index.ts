/**
 * Messages between the browser and the Outpost server, over one WebSocket.
 * Both sides validate with these schemas; the server never trusts the browser's shape.
 */
import { z } from "zod";
import { PasskeyAssertion, type PasskeyChallenge } from "./link.js";
import { MAX_MODES, PERMISSION_MODES, type MaxMode, type PermissionMode } from "./modes.js";

export * from "./modes.js";

export const WS_PATH = "/ws";
export const MAX_INSTRUCTION_LENGTH = 4_000;

// ---------- browser -> server ----------

export const MODEL_NAMES = ["micro", "small", "medium", "high"] as const;
export type ModelName = (typeof MODEL_NAMES)[number];
const ModelField = z.enum(MODEL_NAMES);
const ConversationId = z.string().uuid();

const ModeField = z.enum(PERMISSION_MODES);
const AutoMinutes = z.union([z.literal(15), z.literal(30), z.literal(60)]);

export const ClientMessage = z.discriminatedUnion("type", [
  /** Runs in the open conversation; with none open, starts a new one (with this model, if given). */
  z.object({
    type: z.literal("instruction"),
    text: z.string().trim().min(1).max(MAX_INSTRUCTION_LENGTH),
    model: ModelField.optional(),
    /** For a new conversation: the workspace it works in. */
    workspace: z.number().int().positive().optional(),
    /** For a new conversation: its permission mode (minutes for Auto). */
    mode: ModeField.optional(),
    minutes: AutoMinutes.optional(),
  }),
  /** Approving needs `assertion` (the person's passkey signed the request's challenge) when the server asks for one. */
  z.object({ type: z.literal("approval"), id: z.string().min(1).max(64), approved: z.boolean(), assertion: PasskeyAssertion.optional() }),
  z.object({ type: z.literal("stop") }),
  /** Put back the files one approved change touched. */
  z.object({ type: z.literal("undo"), id: z.string().uuid() }),
  /** Show a saved conversation in this tab. */
  z.object({ type: z.literal("open"), id: ConversationId }),
  /** Leave the open conversation; the next instruction starts a new one. */
  z.object({ type: z.literal("new") }),
  /** Change the model of the open conversation (from the next instruction on). */
  z.object({ type: z.literal("set_model"), model: ModelField }),
  /** Change the permission mode of the open conversation; applies from the next step. Auto needs minutes. */
  z.object({ type: z.literal("set_mode"), mode: ModeField, minutes: AutoMinutes.optional() }),
]);
export type ClientMessage = z.infer<typeof ClientMessage>;

// ---------- server -> browser ----------

/** One line in the live step log. */
export type StepKind =
  | "thinking"
  | "tool_call"
  | "tool_ok"
  | "tool_error"
  | "blocked"
  | "invalid_reply"
  | "retry"
  | "auto"
  | "mode"
  /** The AI wanted to finish without proof and was sent back. */
  | "check"
  /** Older steps were shortened to keep the conversation small. */
  | "note";

/** The agent's own record of the last command a task ran, attached to its reply. */
export type ReplyProof = {
  command: string;
  exitCode: number | null;
  /** When the proof is an http_check: the status it got (0: no answer). */
  http?: number;
  tail: string;
  /** The last run worked and nothing changed after it. */
  verified: boolean;
  note?: string;
};

/** How much of its limits a running task has used. */
export type TaskProgress = { step: number; maxSteps: number; tokens: number; maxTokens: number; elapsedMs: number; maxMinutes: number };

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
  /** The workspace it works in; fixed for the life of the conversation. */
  workspaceId: number;
  title: string;
  model: string;
  createdAt: string;
  updatedAt: string;
  busy: boolean;
  tokens: TokenUsage;
  /** Its permission mode, already lowered to what the workspace allows. */
  mode: PermissionMode;
  /** When Auto switches back (only in Auto). */
  autoUntil: string | null;
};

export type ModelChoice = { allowed: string[]; default: string };

/** A workspace as users see it: a name, never the path on the server. */
export type WorkspaceInfo = {
  id: number;
  name: string;
  mode: "read" | "write";
  /** The most automatic permission mode conversations here may use. */
  maxMode: MaxMode;
  /** False when it is archived, or its folder is missing or no longer inside a workspace root. */
  available: boolean;
  /** Archived workspaces are listed only so their conversations can still be read. */
  archived: boolean;
};

/** A file an approved change touched, relative to the workspace. */
export type ChangedFile = { path: string; status: "added" | "modified" | "deleted" };

export type ChangeInfo = {
  id: string;
  tool: string;
  files: ChangedFile[];
  /** Folders the change created (git keeps no empty folders, so they are listed apart). */
  createdDirs: string[];
  /** Folders the change deleted, for the same reason. */
  deletedDirs: string[];
  at: string;
  /** A system folder (like /etc) the files are in, when the change was outside the working folder. */
  area?: string;
};

/** One entry in the file browser. */
export type FileEntry = { name: string; type: "file" | "dir"; size: number | null; modified: string | null };

export type ServerMessage =
  | { type: "hello"; user: string; role: Role; workspaces: WorkspaceInfo[]; models: ModelChoice; gateway: GatewayStatus | null }
  /** The workspaces changed (admin page). */
  | { type: "workspaces"; items: WorkspaceInfo[] }
  /** The user's saved conversations, newest first. Sent on connect and whenever one changes. */
  | { type: "conversation_list"; items: ConversationSummary[] }
  /** The conversation this tab shows (null: none yet). The timeline is replayed right after it. */
  | { type: "conversation"; conversation: ConversationSummary | null }
  | { type: "busy"; busy: boolean }
  | { type: "user_message"; text: string; at: string }
  | { type: "step"; step: Step }
  /** Output of a running command, as it comes. Shown live only; the step after it keeps the start and end. */
  | { type: "output"; step: number; tool: string; text: string }
  | {
      type: "approval_request";
      id: string;
      tool: string;
      args: unknown;
      why: string;
      preview?: ApprovalPreview;
      expiresAt: string;
      /** Whether this change can be undone afterwards; the reason when it can't. */
      undo?: { available: boolean; reason?: string };
      /** Approving needs a passkey: what to sign and which passkeys the server trusts for this person. */
      signing?: PasskeyChallenge;
    }
  | { type: "approval_closed"; id: string; outcome: "approved" | "rejected" | "expired" | "stopped" }
  | { type: "reply"; status: "finished" | "stopped"; text: string; at: string; usage?: TokenUsage; proof?: ReplyProof }
  /** A running task's use of its limits. Shown live only. */
  | { type: "progress"; progress: TaskProgress }
  /** An approved change was made and saved in a snapshot, so it can be undone. */
  | { type: "change"; change: ChangeInfo }
  | { type: "change_undone"; id: string; at: string }
  | { type: "gateway"; status: GatewayStatus }
  | { type: "error"; message: string };
export * from "./link.js";
export * from "./link-session.js";
