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

export type GuardResult =
  | { ok: true; resolved: string }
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

export class PathGuard {
  private constructor(readonly root: string) {}

  /** `root` must exist. It is stored in its real, resolved form. */
  static async create(root: string): Promise<PathGuard> {
    if (!path.isAbsolute(root)) throw new Error(`allowed root must be an absolute path: ${root}`);
    const real = await fs.realpath(root).catch(() => {
      throw new Error(`allowed root does not exist: ${root}. Create it first.`);
    });
    const stat = await fs.stat(real);
    if (!stat.isDirectory()) throw new Error(`allowed root is not a folder: ${real}`);
    if (path.parse(real).root === real) throw new Error("allowed root cannot be a drive or file-system root");
    return new PathGuard(real);
  }

  /**
   * Check a path the AI supplied. Relative paths are taken as relative to the
   * allowed root. Every segment is checked against the protected names.
   */
  async check(input: string): Promise<GuardResult> {
    const raw = checkRawInput(input);
    if (raw) return { ok: false, reason: raw };

    const absolute = path.resolve(this.root, input);
    // Lexical check first: cheap, and gives a clear message for ../ escapes.
    if (!isInside(this.root, absolute)) {
      return { ok: false, reason: "path is outside the allowed folder" };
    }

    for (const segment of path.relative(this.root, absolute).split(path.sep).filter(Boolean)) {
      const bad = checkName(segment);
      if (bad) return { ok: false, reason: bad };
    }

    // Real-path check: follows symlinks and junctions that point elsewhere.
    let resolved: string;
    try {
      resolved = await realpathAllowingMissing(absolute);
    } catch (err) {
      return { ok: false, reason: `path could not be resolved (${(err as NodeJS.ErrnoException).code ?? "error"})` };
    }
    if (!isInside(this.root, resolved)) {
      return { ok: false, reason: "path leads outside the allowed folder through a link" };
    }
    return { ok: true, resolved };
  }
}
