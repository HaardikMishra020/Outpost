/**
 * Cleans tool output before it goes to the AI (and so to the gateway, which keeps it 30 days):
 * - local paths become paths relative to the allowed folder
 * - lines and tree entries with protected names (.env, .git, keys ...) are dropped
 * - things that look like secrets are redacted
 * - output is capped in size
 */
import path from "node:path";
import { isProtectedName } from "../guard.js";

export const MAX_OUTPUT_CHARS = 20_000;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Replace every spelling of the root (either slash, any case on Windows) with a relative form. */
export function relativizePaths(text: string, root: string): string {
  // Plain, forward-slash, and escaped (as in JSON or quoted diff headers: C:\\Users\\...) spellings.
  const back = root.replace(/\//g, "\\");
  const variants = [back.replace(/\\/g, "\\\\"), root, root.replace(/\\/g, "/"), back];
  let out = text;
  const flags = process.platform === "win32" ? "gi" : "g";
  for (const v of [...new Set(variants)]) {
    // root + separator(s) -> "" ; bare root -> "."
    out = out.replace(new RegExp(`${escapeRe(v)}(?:\\\\\\\\|[\\\\/])`, flags), "");
    out = out.replace(new RegExp(`${escapeRe(v)}(?![\\w])`, flags), ".");
  }
  return out;
}

/** True if any segment of a path-like string is a protected name. */
export function hasProtectedSegment(p: string): boolean {
  return p.split(/[\\/]/).some((seg) => seg && isProtectedName(seg.trim()));
}

/** For list/search output: drop lines that mention a protected name. */
export function dropProtectedLines(text: string): { text: string; hidden: number } {
  let hidden = 0;
  const kept = text.split("\n").filter((line) => {
    const name = line.replace(/^\s*\[(FILE|DIR)\]\s*/, "").replace(/\s{2,}.*$/, "").trim();
    const bad = name.length > 0 && hasProtectedSegment(name);
    if (bad) hidden++;
    return !bad;
  });
  return { text: kept.join("\n"), hidden };
}

type TreeEntry = { name: string; type: string; children?: TreeEntry[] };

/** For directory_tree's JSON: remove protected entries at any depth. */
export function dropProtectedTree(json: string): { text: string; hidden: number } {
  let hidden = 0;
  const walk = (entries: TreeEntry[]): TreeEntry[] =>
    entries
      .filter((e) => {
        const bad = isProtectedName(e.name);
        if (bad) hidden++;
        return !bad;
      })
      .map((e) => (e.children ? { ...e, children: walk(e.children) } : e));
  try {
    const parsed = JSON.parse(json) as TreeEntry[] | TreeEntry;
    const cleaned = Array.isArray(parsed) ? walk(parsed) : walk([parsed]);
    return { text: JSON.stringify(cleaned, null, 1), hidden };
  } catch {
    return dropProtectedLines(json);
  }
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]"],
  [/\b(?:air|cgw)_[A-Za-z0-9_-]{12,}/g, "[REDACTED GATEWAY KEY]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED AWS KEY]"],
  [/\bsk-[A-Za-z0-9_-]{20,}/g, "[REDACTED API KEY]"],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}/g, "[REDACTED GITHUB TOKEN]"],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, "[REDACTED SLACK TOKEN]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED JWT]"],
  // key = value / key: value where the key name says it is secret
  [
    /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|client[_-]?secret)[A-Za-z0-9_.-]*)(\s*[:=]\s*)("[^"\n]+"|'[^'\n]+'|[^\s,;]+)/gi,
    "$1$2[REDACTED]",
  ],
];

export function redactSecrets(text: string): { text: string; redacted: number } {
  let redacted = 0;
  let out = text;
  for (const [re, replacement] of SECRET_PATTERNS) {
    out = out.replace(re, (...m) => {
      redacted++;
      return typeof replacement === "string" ? replacement.replace(/\$(\d)/g, (_, i) => String(m[Number(i)] ?? "")) : "";
    });
  }
  return { text: out, redacted };
}

export function cap(text: string, max = MAX_OUTPUT_CHARS): string {
  return text.length <= max ? text : `${text.slice(0, max)}\n... [cut: ${text.length - max} more characters]`;
}

/** Path shown to the AI and the user for a resolved absolute path. */
export function shownPath(root: string, resolved: string): string {
  const rel = path.relative(root, resolved);
  if (rel === "") return ".";
  // Outside the working folder (broad access): the full path.
  return rel.startsWith("..") || path.isAbsolute(rel) ? resolved : rel;
}
