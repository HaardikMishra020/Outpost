/** Permission modes, from least to most automatic (the same list as @outpost/agent's). */
export const PERMISSION_MODES = ["plan", "ask", "risky", "auto"] as const;
export type PermissionMode = (typeof PERMISSION_MODES)[number];
/** The most automatic mode a workspace may allow. */
export const MAX_MODES = ["ask", "risky", "auto"] as const;
export type MaxMode = (typeof MAX_MODES)[number];
/** How long Auto lasts before it switches back. */
export const AUTO_MINUTES = [15, 30, 60] as const;
