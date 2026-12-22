/**
 * Permission modes and risk levels: which tool calls run straight away and
 * which wait for the user. Fixed rules in code; the AI never judges its own risk.
 *
 * Blocked actions never get here: the guard inside each tool (and its preview)
 * refuses them in every mode.
 */
import type { AgentTool } from "./tools.js";

/** From least to most automatic. "plan" offers no tools that change anything. */
export const PERMISSION_MODES = ["plan", "ask", "risky", "auto"] as const;
export type PermissionMode = (typeof PERMISSION_MODES)[number];

/** The most automatic mode a workspace may allow ("plan" is always allowed). */
export const MAX_MODES = ["ask", "risky", "auto"] as const;
export type MaxMode = (typeof MAX_MODES)[number];

export const DEFAULT_MODE: PermissionMode = "risky";
export const AUTO_MINUTES = [15, 30, 60] as const;

/**
 * critical: changes where a mistake can lock the owner out or break the server
 * (SSH, sudo, users, firewall, network, disks, rebooting), or a command line
 * Outpost can't check part by part. It always asks, in every mode, even Auto.
 */
export type Risk = "safe" | "normal" | "risky" | "critical";

export const RISK_ORDER: Risk[] = ["safe", "normal", "risky", "critical"];

/** The higher of two risks. */
export function maxRisk(a: Risk, b: Risk): Risk {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b;
}

const rank = (m: PermissionMode) => PERMISSION_MODES.indexOf(m);

/** The mode, lowered to what the workspace allows. */
export function capMode(mode: PermissionMode, max: MaxMode): PermissionMode {
  return rank(mode) > rank(max) ? max : mode;
}

export function modeAllowed(mode: PermissionMode, max: MaxMode): boolean {
  return rank(mode) <= rank(max);
}

/**
 * Tools that change files in one small, known way, and whose change is
 * snapshotted: normal risk when undo works. Any other tool that changes
 * something (a new MCP tool, delete) counts as risky until it is listed here.
 */
const NORMAL_WHEN_UNDOABLE = new Set([
  "create_directory",
  "create_folder",
  "write_file",
  "edit_file",
  "append_file",
  "move_file",
  "copy_file",
]);

export function riskOf(tool: Pick<AgentTool, "name" | "writes">, ctx: { undo: boolean }): Risk {
  if (!tool.writes) return "safe";
  if (!ctx.undo) return "risky"; // can't be undone
  return NORMAL_WHEN_UNDOABLE.has(tool.name) ? "normal" : "risky";
}

/** Whether this call waits for the user in this mode. */
export function needsApproval(mode: PermissionMode, risk: Risk): boolean {
  if (risk === "critical") return true;
  switch (mode) {
    case "plan":
    case "ask":
      return risk !== "safe";
    case "risky":
      return risk === "risky";
    case "auto":
      return false;
  }
}

/** Added to the AI's instructions in plan mode, where only reading tools are offered. */
export const PLAN_RULE =
  "Plan only: you cannot change anything in this conversation. Read what you need, then finish with a short numbered plan of the exact changes you would make. The user will switch the mode to let you carry it out.";

export const MODE_LABELS: Record<PermissionMode, string> = {
  plan: "Plan only",
  ask: "Ask every time",
  risky: "Ask for risky only",
  auto: "Auto",
};
