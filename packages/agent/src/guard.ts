/**
 * Path guard: decides whether a path the AI asked for may be touched.
 *
 * This is the real enforcement point. It runs inside each tool's own code, on
 * this machine, so no reply from the AI can get around it.
 *
 * Works on Windows and Linux: it uses the host's own `path` rules, resolves
 * symlinks and junctions with `realpath`, and refuses Windows-only tricks.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { FLOOR_REASON, SECRET_REASON, inFloor, isSecretPath, secretAllowed, type AccessScope } from "./access.js";
import type { RuleSet } from "./rules.js";

export type GuardResult =
  /** outside: the path is outside the working folder (allowed only with a scope). */
  | { ok: true; resolved: string; outside: boolean }
  | { ok: false; reason: string };

const isWindows = process.platform === "win32";

/** File and folder names the agent may never touch, whatever folder they are in. */
const SECRET_NAMES = [
  /^\.env(\..*)?$/i,
  /^\.git$/i,
  /^\.ssh$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /\.(pem|key|p12|pfx|kdbx)$/i,
  /^\.?npmrc$/i,
  /^credentials(\.json)?$/i,
];

/** Device names Windows treats specially in any folder (CON, NUL, COM1 ...). */
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;

/** Folder names: letters, digits, space, dot, dash, underscore. No path separators. */
const SAFE_NAME = /^[\p{L}\p{N} ._-]{1,128}$/u;

export function isProtectedName(name: string): boolean {
  return SECRET_NAMES.some((r) => r.test(name));
}

export function checkName(name: string): string | null {
  if (!SAFE_NAME.test(name)) return `"${name}" has characters that are not allowed`;
  if (name === "." || name === "..") return "relative names are not allowed";
  if (isWindows && /[. ]$/.test(name)) return "names ending in a dot or space are not allowed";
  if (WINDOWS_RESERVED.test(name)) return `"${name}" is a reserved device name`;
  if (SECRET_NAMES.some((r) => r.test(name))) return `"${name}" is a protected name`;
  return null;
}

/** Refuse input shapes we never need, before any path maths happens. */
function checkRawInput(input: string): string | null {
  if (input.length === 0) return "empty path";
  if (input.length > 1024) return "path too long";
  if (input.includes("\0")) return "path contains a null byte";
  if (isWindows) {
    if (/^[\\/]{2}/.test(input)) return "UNC and device paths (\\\\server, \\\\?\\) are not allowed";
    // A colon anywhere but right after a leading drive letter means an
    // alternate data stream (file.txt:hidden) or a drive-relative path.
    const withoutDrive = input.replace(/^[a-zA-Z]:/, "");
    if (withoutDrive.includes(":")) return "colons are not allowed in paths";
    if (/^[a-zA-Z]:(?![\\/])/.test(input)) return "drive-relative paths (C:foo) are not allowed";
  }
  return null;
}

/** True if `child` is `root` or inside it. Case-insensitive on Windows via path.relative. */
export function isInside(root: string, child: string): boolean {
  const rel = path.relative(root, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Resolve the deepest part of `p` that exists through realpath, then add back
 * the parts that do not exist yet. This catches a symlink or junction anywhere
 * along the way, including one the target would be created under.
 */
async function realpathAllowingMissing(p: string): Promise<string> {
  const missing: string[] = [];
  let current = p;
  for (;;) {
    try {
      const real = await fs.realpath(current);
      return missing.length ? path.join(real, ...missing.reverse()) : real;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      const parent = path.dirname(current);
      if (parent === current) throw err; // reached the drive root and nothing exists
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

/**
 * With broad access, names are checked lightly: system names vary (getty@.service,
 * libstdc++.so), so only control characters, protected names and Windows' traps.
 */
function checkSystemName(name: string): string | null {
  if (/[\0-\x1f]/.test(name)) return "names with control characters are not allowed";
  if (isWindows && /[. ]$/.test(name)) return "names ending in a dot or space are not allowed";
  if (isWindows && WINDOWS_RESERVED.test(name)) return `"${name}" is a reserved device name`;
  if (SECRET_NAMES.some((r) => r.test(name))) return `"${name}" is a protected name`;
  return null;
}

/**
 * Decides whether a path may be touched. `root` is the working folder: relative
 * paths start there. Without a scope (as before step 8) nothing outside it may be
 * touched. With a scope (broad access) any path inside the scope's roots may be,
 * except the hard floor (Outpost's own files), secrets unless the server allows
 * them, and what a deny rule covers.
 */
export class PathGuard {
  private constructor(
    readonly root: string,
    readonly scope: AccessScope | null,
    private readonly rules: RuleSet | null,
  ) {}

  /** `root` must exist. It is stored in its real, resolved form. */
  static async create(root: string, scope: AccessScope | null = null, rules: RuleSet | null = null): Promise<PathGuard> {
    if (!path.isAbsolute(root)) throw new Error(`allowed root must be an absolute path: ${root}`);
    const real = await fs.realpath(root).catch(() => {
      throw new Error(`allowed root does not exist: ${root}. Create it first.`);
    });
    const stat = await fs.stat(real);
    if (!stat.isDirectory()) throw new Error(`allowed root is not a folder: ${real}`);
    if (path.parse(real).root === real) throw new Error("allowed root cannot be a drive or file-system root");
    return new PathGuard(real, scope, rules);
  }

  /** The same scope and rules with another working folder. */
  async withRoot(root: string): Promise<PathGuard> {
    return PathGuard.create(root, this.scope, this.rules);
  }

  private reachable(abs: string): boolean {
    return (this.scope?.roots ?? [this.root]).some((r) => isInside(r, abs));
  }

  /**
   * Check a path the AI supplied. Relative paths are taken as relative to the
   * allowed root. Every segment is checked against the protected names.
   */
  async check(input: string, write = false): Promise<GuardResult> {
    const raw = checkRawInput(input);
    if (raw) return { ok: false, reason: raw };

    const absolute = path.resolve(this.root, input);
    // Lexical check first: cheap, and gives a clear message for ../ escapes.
    if (!this.reachable(absolute)) {
      return { ok: false, reason: this.scope ? "path is outside what this server lets Outpost reach (OUTPOST_SCOPE)" : "path is outside the allowed folder" };
    }
    const lexical = this.verdictFor(absolute, write);
    if (lexical) return { ok: false, reason: lexical };

    // Real-path check: follows symlinks and junctions that point elsewhere.
    let resolved: string;
    try {
      resolved = await realpathAllowingMissing(absolute);
    } catch (err) {
      return { ok: false, reason: `path could not be resolved (${(err as NodeJS.ErrnoException).code ?? "error"})` };
    }
    if (!this.reachable(resolved)) {
      return { ok: false, reason: this.scope ? "path leads outside what this server lets Outpost reach, through a link" : "path leads outside the allowed folder through a link" };
    }
    if (resolved !== absolute) {
      const viaLink = this.verdictFor(resolved, write);
      if (viaLink) return { ok: false, reason: `it leads through a link to a place that is not allowed: ${viaLink}` };
    }
    return { ok: true, resolved, outside: !isInside(this.root, resolved) };
  }

  /** Names, the floor, secrets and deny rules for an absolute path. Null when fine. */
  private verdictFor(abs: string, write: boolean): string | null {
    if (inFloor(this.scope, abs)) return FLOOR_REASON;
    const allowedSecret = secretAllowed(this.scope, abs);
    const inside = isInside(this.root, abs);
    const base = inside ? this.root : (this.scope?.roots.find((r) => isInside(r, abs)) ?? this.root);
    for (const segment of path.relative(base, abs).split(path.sep).filter(Boolean)) {
      if (allowedSecret && isProtectedName(segment) && segment.toLowerCase() !== ".git") continue;
      // Without a scope (the folder-only guard of before step 8) names are checked strictly, as then.
      const bad = this.scope ? checkSystemName(segment) : checkName(segment);
      if (bad) return bad;
    }
    if (this.scope && !allowedSecret && isSecretPath(abs)) return SECRET_REASON;
    const denied = this.rules?.denied(abs, write);
    if (denied) return `an admin rule denies it (${denied.text})`;
    return null;
  }
}
