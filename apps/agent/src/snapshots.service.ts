/**
 * Snapshots for undo: a git repository per workspace, kept outside it
 * (OUTPOST_SNAPSHOTS_DIR), so the workspace itself gets no .git folder and a
 * workspace that is already a git repository is left alone.
 *
 * Around every approved change: a snapshot before, the change, a snapshot
 * after. The difference is exactly what the change did. Undo puts those files
 * back, but only if nobody changed them since; otherwise it refuses.
 *
 * Secrets (.env, keys...) are never copied into a snapshot. The agent can't
 * touch them anyway, so there is nothing to undo there.
 */
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { Inject, Injectable, Logger, type OnModuleInit } from "@nestjs/common";
import { isProtectedName, type PathGuard } from "@outpost/agent";
import type { ChangedFile } from "@outpost/shared";
import { CONFIG, type ServerConfig } from "./config.js";
import type { Change } from "./db/changes.js";
import type { Workspace } from "./workspaces.service.js";

/** Workspaces larger than this get no snapshots (the first one copies everything). */
export const SNAPSHOT_LIMITS = { files: 20_000, bytes: 500 * 1024 * 1024 };

const SECRET_GLOBS = [".env", ".env.*", ".ssh", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", ".npmrc", "npmrc", "credentials", "credentials.json"];
/** Made by tools and rebuilt at will (a command's venv, packages, caches): never snapshotted, so not undone. */
export const REBUILT_DIRS = [".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"];
const EXCLUDE = [
  ...SECRET_GLOBS.flatMap((g) => [`:(exclude,glob,icase)**/${g}`, `:(exclude,glob,icase)**/${g}/**`]),
  ...REBUILT_DIRS.map((d) => `:(exclude,glob)**/${d}/**`),
];

const GIT_CONFIG = [
  "core.autocrlf=false",
  "core.safecrlf=false",
  "core.longpaths=true",
  "core.quotepath=false",
  "core.fsmonitor=false",
  "core.hooksPath=.outpost-no-hooks",
  "safe.directory=*",
  "commit.gpgsign=false",
  "advice.addEmbeddedRepo=false",
  "user.name=Outpost",
  "user.email=outpost@localhost",
].flatMap((c) => ["-c", c]);

/** A refusal with a message for the person. */
export class UndoError extends Error {}

export type SnapshotStatus = { available: true } | { available: false; reason: string };
export type Recorded = { before: string; after: string; files: ChangedFile[]; createdDirs: string[]; deletedDirs: string[] };

type Repo = { gitDir: string; workTree: string; label: string; exclude: string[]; status: Promise<SnapshotStatus> };

/** What gets snapshotted: a workspace (working folder), or a system folder like /etc (step 8). */
type Tree = { key: string; path: string; label: string; exclude: string[] };

/** Secrets of a system folder, never copied into its snapshots (relative to /etc). */
const ETC_SECRETS = ["shadow", "shadow-", "gshadow", "gshadow-", "ssh/ssh_host_*_key", "ssl/private/**", "letsencrypt/**", "sudoers.d/*.pass"];

@Injectable()
export class SnapshotsService implements OnModuleInit {
  private readonly logger = new Logger("Snapshots");
  private gitOk: Promise<boolean> = Promise.resolve(false);
  private readonly repos = new Map<string, Repo>();
  private readonly locks = new Map<string, Promise<unknown>>();

  constructor(@Inject(CONFIG) private readonly cfg: Pick<ServerConfig, "snapshotsDir"> & Partial<Pick<ServerConfig, "floor">>) {}

  private tree(workspace: Workspace): Tree {
    return { key: `workspace-${workspace.id}`, path: workspace.path, label: `"${workspace.name}"`, exclude: this.floorInside(workspace.path) };
  }

  /** A system folder kept in snapshots (/etc), with its secrets and Outpost's own settings left out. */
  private areaTree(area: string): Tree {
    const slug = area.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "") || "root";
    const secrets = path.basename(area) === "etc" ? ETC_SECRETS.map((g) => `:(exclude,glob)${g}`) : [];
    return { key: `system-${slug}`, path: area, label: area, exclude: [...secrets, ...this.floorInside(area)] };
  }

  /** Outpost's own files inside a folder, as pathspecs that leave them out. */
  private floorInside(root: string): string[] {
    return (this.cfg.floor ?? [])
      .map((f) => path.relative(root, f))
      .filter((rel) => rel && !rel.startsWith("..") && !path.isAbsolute(rel))
      .map((rel) => `:(exclude,literal)${rel.split(path.sep).join("/")}`);
  }

  /** Whether changes in a system folder (like /etc) can be undone. */
  areaStatus(area: string): Promise<SnapshotStatus> {
    return this.repoFor(this.areaTree(area)).status;
  }

  /** Run a change between two snapshots of a system folder. */
  aroundArea<T>(area: string, tool: string, change: () => Promise<T>): Promise<{ result: T; recorded: Recorded | null }> {
    return this.aroundTree(this.areaTree(area), tool, change);
  }

  /** Undo a change recorded in a system folder. */
  undoArea(change: Change, guard: PathGuard): Promise<void> {
    return this.undoTree(this.areaTree(change.area!), change, guard);
  }

  onModuleInit() {
    this.gitOk = run(["--version"])
      .then((v) => {
        this.logger.log(`Undo snapshots with ${v.trim()} in ${this.cfg.snapshotsDir}`);
        return true;
      })
      .catch(() => {
        this.logger.warn("git was not found, so approved changes can't be undone. Install git to turn undo on.");
        return false;
      });
    return this.gitOk;
  }

  /** Whether changes in this workspace can be undone. Sets up its repository on first use. */
  status(workspace: Workspace): Promise<SnapshotStatus> {
    return this.repoFor(this.tree(workspace)).status;
  }

  /** Run an approved change between two snapshots. Without snapshots, just run it. */
  async around<T>(
    workspace: Workspace,
    guard: PathGuard,
    tool: string,
    args: Record<string, unknown>,
    change: () => Promise<T>,
  ): Promise<{ result: T; recorded: Recorded | null }> {
    return this.aroundTree(this.tree(workspace), tool, change, guard, args);
  }

  private async aroundTree<T>(
    tree: Tree,
    tool: string,
    change: () => Promise<T>,
    guard?: PathGuard,
    args: Record<string, unknown> = {},
  ): Promise<{ result: T; recorded: Recorded | null }> {
    const repo = this.repoFor(tree);
    if (!(await repo.status).available) return { result: await change(), recorded: null };

    return this.locked(tree.key, async () => {
      let before: string;
      try {
        before = await this.snapshot(repo, `before ${tool}`);
      } catch (err) {
        this.logger.warn(`snapshot before ${tool} in ${tree.label} failed: ${String(err)}`);
        return { result: await change(), recorded: null };
      }
      // git keeps no empty folders: note the top folder a create_directory makes.
      const newDir = guard && tool === "create_directory" && typeof args.path === "string" ? await topMissing(guard, args.path) : null;
      // ...nor deleted ones: note every folder a delete may remove.
      const dirsBefore = guard && tool === "delete_path" && typeof args.path === "string" ? await foldersUnder(guard, args.path) : [];
      const root = tree.path;

      const result = await change();
      try {
        const after = await this.snapshot(repo, `after ${tool}`);
        const files = await this.diff(repo, before, after);
        const createdDirs = newDir && (await isDir(newDir)) && !rel(root, newDir).startsWith("..") ? [rel(root, newDir)] : [];
        const deletedDirs: string[] = [];
        for (const d of dirsBefore) if (!(await isDir(path.join(root, d)))) deletedDirs.push(d);
        if (!files.length && !createdDirs.length && !deletedDirs.length) return { result, recorded: null };
        return { result, recorded: { before, after, files, createdDirs, deletedDirs } };
      } catch (err) {
        this.logger.warn(`snapshot after ${tool} in ${tree.label} failed: ${String(err)}`);
        return { result, recorded: null };
      }
    });
  }

  /**
   * What changed since the last snapshot, recorded as one change: for programs
   * that keep running and change files between steps (start_process).
   */
  async catchUp(workspace: Workspace): Promise<Recorded | null> {
    const tree = this.tree(workspace);
    const repo = this.repoFor(tree);
    if (!(await repo.status).available) return null;
    return this.locked(tree.key, async () => {
      try {
        const before = (await this.git(repo, ["rev-parse", "-q", "--verify", "HEAD"]).catch(() => "")).trim();
        if (!before) return null;
        const after = await this.snapshot(repo, "while a program ran");
        if (after === before) return null;
        const files = await this.diff(repo, before, after);
        return files.length ? { before, after, files, createdDirs: [], deletedDirs: [] } : null;
      } catch (err) {
        this.logger.warn(`snapshot of a running program's changes in "${workspace.name}" failed: ${String(err)}`);
        return null;
      }
    });
  }

  /** Put back what a change did. Refuses if any of its files changed since. */
  async undo(change: Change, workspace: Workspace, guard: PathGuard): Promise<void> {
    return this.undoTree(this.tree(workspace), change, guard);
  }

  private async undoTree(tree: Tree, change: Change, guard: PathGuard): Promise<void> {
    const repo = this.repoFor(tree);
    const status = await repo.status;
    if (!status.available) throw new UndoError(`Undo is not available in ${tree.label}: ${status.reason}`);

    await this.locked(tree.key, async () => {
      const now = await this.snapshot(repo, `before undo ${change.id}`);
      const paths = change.files.map((f) => f.path);
      const since = paths.length ? await this.diff(repo, change.after, now, paths) : [];
      if (since.length) {
        throw new UndoError(
          `${list(since.map((f) => f.path))} changed after this change, so it can't be undone. Undo the later changes first.`,
        );
      }
      for (const dir of change.createdDirs) {
        const abs = await checked(guard, dir);
        if ((await isDir(abs)) && (await hasFiles(abs))) throw new UndoError(`The folder ${dir} has files in it now, so it can't be undone.`);
      }

      for (const dir of change.deletedDirs) {
        const abs = await checked(guard, dir);
        const s = await fs.lstat(abs).catch(() => null);
        if (s && !s.isDirectory()) throw new UndoError(`${dir} is now a file, so the deleted folder can't be put back.`);
      }

      // Every path goes through the workspace's guard again before anything is written.
      const resolved = new Map<string, string>();
      for (const p of paths) resolved.set(p, await checked(guard, p));
      // Deleted folders first (parents before children), so empty ones come back too.
      for (const dir of [...change.deletedDirs].sort((a, b) => a.length - b.length)) await fs.mkdir(path.join(guard.root, dir), { recursive: true });

      const restore = change.files.filter((f) => f.status !== "added").map((f) => `:(literal)${f.path}`);
      for (let i = 0; i < restore.length; i += 100) {
        await this.git(repo, ["restore", `--source=${change.before}`, "--worktree", "--", ...restore.slice(i, i + 100)]);
      }
      for (const f of change.files.filter((f) => f.status === "added")) {
        const abs = resolved.get(f.path)!;
        await fs.rm(abs, { force: true });
        await this.removeEmptyParents(repo, change.before, guard.root, path.dirname(abs));
      }
      for (const dir of change.createdDirs) await removeEmptyTree(path.join(guard.root, dir));
      await this.snapshot(repo, `undo ${change.id}`);
    });
  }

  // ---------- git ----------

  private repoFor(tree: Tree): Repo {
    let repo = this.repos.get(tree.key);
    if (!repo || repo.workTree !== tree.path) {
      const gitDir = path.join(this.cfg.snapshotsDir, `${tree.key}.git`);
      repo = { gitDir, workTree: tree.path, label: tree.label, exclude: tree.exclude, status: Promise.resolve({ available: false, reason: "starting" }) };
      repo.status = this.prepare(repo);
      this.repos.set(tree.key, repo);
    }
    return repo;
  }

  private async prepare(repo: Repo): Promise<SnapshotStatus> {
    if (!(await this.gitOk)) return { available: false, reason: "git is not installed on the server" };
    const size = await measure(repo.workTree);
    if (size.files > SNAPSHOT_LIMITS.files || size.bytes > SNAPSHOT_LIMITS.bytes) {
      return { available: false, reason: "the workspace is too large for snapshots" };
    }
    try {
      if (!(await exists(path.join(repo.gitDir, "HEAD")))) {
        await fs.mkdir(repo.gitDir, { recursive: true });
        await this.git(repo, ["init", "-q"]);
      }
      return { available: true };
    } catch (err) {
      this.logger.warn(`could not set up snapshots for ${repo.workTree}: ${String(err)}`);
      return { available: false, reason: "the snapshot store could not be set up" };
    }
  }

  private git(repo: Repo, args: string[]) {
    return run([...GIT_CONFIG, `--git-dir=${repo.gitDir}`, `--work-tree=${repo.workTree}`, ...args], repo.workTree);
  }

  /** Commit the workspace as it is now; reuses the last commit when nothing changed. */
  private async snapshot(repo: Repo, message: string): Promise<string> {
    // Nested repositories are left out: git would add them as links to their own history,
    // and fails outright on one with no commit yet.
    const nested = (await nestedRepos(repo.workTree)).map((rel) => `:(exclude,literal)${rel}`);
    await this.git(repo, ["add", "--all", "--force", "--ignore-errors", "--", ".", ...EXCLUDE, ...repo.exclude, ...nested]);
    const tree = (await this.git(repo, ["write-tree"])).trim();
    const head = (await this.git(repo, ["rev-parse", "-q", "--verify", "HEAD"]).catch(() => "")).trim();
    if (head && (await this.git(repo, ["rev-parse", `${head}^{tree}`])).trim() === tree) return head;
    const commit = (await this.git(repo, ["commit-tree", tree, ...(head ? ["-p", head] : []), "-m", message])).trim();
    await this.git(repo, ["update-ref", "HEAD", commit]);
    return commit;
  }

  private async diff(repo: Repo, a: string, b: string, paths?: string[]): Promise<ChangedFile[]> {
    const out = await this.git(repo, ["diff", "--no-renames", "--name-status", "-z", a, b, "--", ...(paths ?? []).map((p) => `:(literal)${p}`)]);
    const parts = out.split("\0").filter(Boolean);
    const files: ChangedFile[] = [];
    for (let i = 0; i + 1 < parts.length; i += 2) {
      const s = parts[i]![0];
      files.push({ path: parts[i + 1]!, status: s === "A" ? "added" : s === "D" ? "deleted" : "modified" });
    }
    return files;
  }

  /** Remove folders left empty by an undo, unless they existed before the change. */
  private async removeEmptyParents(repo: Repo, before: string, root: string, dir: string) {
    while (dir !== root && dir.startsWith(root)) {
      const relDir = rel(root, dir);
      const existed = await this.git(repo, ["cat-file", "-e", `${before}:${relDir}`]).then(
        () => true,
        () => false,
      );
      if (existed) return;
      try {
        await fs.rmdir(dir);
      } catch {
        return; // not empty
      }
      dir = path.dirname(dir);
    }
  }

  private locked<T>(id: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(id) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    this.locks.set(
      id,
      next.catch(() => undefined),
    );
    return next;
  }
}

function run(args: string[], cwd?: string): Promise<string> {
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" };
  for (const k of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_CEILING_DIRECTORIES"]) delete env[k];
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd, env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      if (err) reject(new Error(`git ${args.find((a) => !a.startsWith("-") && !a.includes("=")) ?? ""} failed: ${stderr.trim() || err.message}`));
      else resolve(stdout);
    });
  });
}

const rel = (root: string, abs: string) => path.relative(root, abs).split(path.sep).join("/");
const list = (paths: string[]) => (paths.length > 3 ? `${paths.slice(0, 3).join(", ")} and ${paths.length - 3} more` : paths.join(", "));

async function exists(p: string) {
  return fs.stat(p).then(
    () => true,
    () => false,
  );
}

async function isDir(p: string) {
  return (await fs.stat(p).catch(() => null))?.isDirectory() ?? false;
}

async function checked(guard: PathGuard, p: string): Promise<string> {
  const r = await guard.check(p);
  if (!r.ok) throw new UndoError(`Undo refused for ${p}: ${r.reason}.`);
  return r.resolved;
}

/** `p` and every folder inside it, workspace-relative, if `p` is a folder. */
async function foldersUnder(guard: PathGuard, p: string): Promise<string[]> {
  const r = await guard.check(p);
  if (!r.ok || r.resolved === guard.root || !(await isDir(r.resolved))) return [];
  const out: string[] = [];
  const walk = async (dir: string) => {
    out.push(rel(guard.root, dir));
    for (const e of await fs.readdir(dir, { withFileTypes: true }).catch(() => [])) {
      if (e.isDirectory() && !e.isSymbolicLink()) await walk(path.join(dir, e.name));
    }
  };
  await walk(r.resolved);
  return out;
}

/** The highest folder on the way to `p` that does not exist yet (what create_directory will make). */
async function topMissing(guard: PathGuard, p: string): Promise<string | null> {
  const r = await guard.check(p);
  if (!r.ok || (await exists(r.resolved))) return null;
  let top = r.resolved;
  while (path.dirname(top) !== top && !(await exists(path.dirname(top)))) top = path.dirname(top);
  return top;
}

async function hasFiles(dir: string): Promise<boolean> {
  for (const e of await fs.readdir(dir, { withFileTypes: true })) {
    if (!e.isDirectory() || (await hasFiles(path.join(dir, e.name)))) return true;
  }
  return false;
}

/** Remove a folder only if it holds nothing but empty folders. */
async function removeEmptyTree(dir: string) {
  if (!(await isDir(dir)) || (await hasFiles(dir))) return;
  await fs.rm(dir, { recursive: true });
}

/** Files and bytes in a folder (skipping .git and protected names), stopping once over the limits. */
/** Folders below the root that are git repositories of their own (they have a .git), relative, with "/". */
async function nestedRepos(root: string): Promise<string[]> {
  const found: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    if (dir !== root && entries.some((e) => e.name === ".git")) {
      found.push(path.relative(root, dir).split(path.sep).join("/"));
      return;
    }
    for (const e of entries) {
      if (e.isDirectory() && !e.isSymbolicLink() && e.name !== ".git") await walk(path.join(dir, e.name));
    }
  };
  await walk(root);
  return found;
}

async function measure(root: string): Promise<{ files: number; bytes: number }> {
  const total = { files: 0, bytes: 0 };
  const walk = async (dir: string): Promise<void> => {
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      if (total.files > SNAPSHOT_LIMITS.files || total.bytes > SNAPSHOT_LIMITS.bytes) return;
      if (e.name === ".git" || isProtectedName(e.name) || e.isSymbolicLink()) continue;
      if (e.isDirectory() && REBUILT_DIRS.includes(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (e.isFile()) {
        total.files++;
        total.bytes += (await fs.stat(full).catch(() => null))?.size ?? 0;
      }
    }
  };
  await walk(root);
  return total;
}
