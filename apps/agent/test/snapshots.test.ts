/** Undo with git snapshots, against real git in temp folders. */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PathGuard } from "@outpost/agent";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Change } from "../src/db/changes.js";
import type { Workspace } from "../src/workspaces.service.js";
import { SNAPSHOT_LIMITS, SnapshotsService, UndoError } from "../src/snapshots.service.js";

let base: string;
let root: string;
let svc: SnapshotsService;
let guard: PathGuard;
let ws: Workspace;
let nextWs = 1;

const read = (p: string) => fs.readFileSync(path.join(root, p), "utf8");
const has = (p: string) => fs.existsSync(path.join(root, p));
const write = (p: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true });
  fs.writeFileSync(path.join(root, p), text);
};

/** Run a change the way the agent does, and keep the record as a Change. */
async function change(tool: string, args: Record<string, unknown>, fn: () => void): Promise<Change> {
  const { recorded } = await svc.around(ws, guard, tool, args, async () => fn());
  expect(recorded).not.toBeNull();
  return { id: `c${Math.random()}`, conversationId: "x", workspaceId: ws.id, tool, at: "", undoneAt: null, ...recorded! };
}

beforeEach(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-snap-")));
  root = path.join(base, "ws");
  fs.mkdirSync(root);
  write("keep.md", "keep");
  write("notes/a.md", "A1");
  write(".env", "SECRET=1");
  svc = new SnapshotsService({ snapshotsDir: path.join(base, "snapshots") });
  await svc.onModuleInit();
  guard = await PathGuard.create(root);
  ws = { id: nextWs++, name: "ws", path: root, mode: "write", writeExtensions: null, archived: false, mcpServers: [], maxMode: "risky" };
});

afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

describe("undo snapshots", () => {
  it("records exactly what a change did, and undo puts it back", async () => {
    expect(await svc.status(ws)).toEqual({ available: true });
    const c = await change("write_file", { path: "notes/a.md" }, () => {
      write("notes/a.md", "A2");
      write("notes/b.md", "B");
    });
    expect(c.files).toEqual([
      { path: "notes/a.md", status: "modified" },
      { path: "notes/b.md", status: "added" },
    ]);
    await svc.undo(c, ws, guard);
    expect(read("notes/a.md")).toBe("A1");
    expect(has("notes/b.md")).toBe(false);
    expect(read("keep.md")).toBe("keep");
  });

  it("puts a moved file back and removes the folder the move created", async () => {
    const c = await change("move_file", { source: "notes/a.md", destination: "archive/2026/a.md" }, () => {
      fs.mkdirSync(path.join(root, "archive", "2026"), { recursive: true });
      fs.renameSync(path.join(root, "notes", "a.md"), path.join(root, "archive", "2026", "a.md"));
    });
    await svc.undo(c, ws, guard);
    expect(read("notes/a.md")).toBe("A1");
    expect(has("archive")).toBe(false);
  });

  it("refuses to undo when a file changed since, so later work is never lost", async () => {
    const first = await change("edit_file", { path: "notes/a.md" }, () => write("notes/a.md", "A2"));
    const second = await change("edit_file", { path: "notes/a.md" }, () => write("notes/a.md", "A3"));
    await expect(svc.undo(first, ws, guard)).rejects.toThrow(/notes\/a.md changed after this change/);
    expect(read("notes/a.md")).toBe("A3");
    // Undo the later one first, then the earlier one works.
    await svc.undo(second, ws, guard);
    await svc.undo(first, ws, guard);
    expect(read("notes/a.md")).toBe("A1");

    // A change made outside Outpost counts too.
    const third = await change("write_file", { path: "notes/c.md" }, () => write("notes/c.md", "C"));
    write("notes/c.md", "edited by hand");
    const err = await svc.undo(third, ws, guard).catch((e) => e);
    expect(err).toBeInstanceOf(UndoError);
    expect(read("notes/c.md")).toBe("edited by hand");
  });

  it("undoes a new folder only while it is still empty", async () => {
    const mk = () => fs.mkdirSync(path.join(root, "projects", "q1"), { recursive: true });
    const c = await change("create_directory", { path: "projects/q1" }, mk);
    expect(c.files).toEqual([]);
    expect(c.createdDirs).toEqual(["projects"]);
    await svc.undo(c, ws, guard);
    expect(has("projects")).toBe(false);

    const again = await change("create_directory", { path: "projects/q1" }, mk);
    write("projects/q1/plan.md", "later");
    await expect(svc.undo(again, ws, guard)).rejects.toThrow(/has files in it/);
    expect(read("projects/q1/plan.md")).toBe("later");
  });

  it("never copies secrets into a snapshot, and leaves a workspace's own git alone", async () => {
    fs.mkdirSync(path.join(root, ".git"));
    fs.writeFileSync(path.join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    const c = await change("write_file", { path: "x.md" }, () => {
      write("x.md", "X");
      write(".env", "SECRET=2");
      write("deep/id_rsa", "KEY");
    });
    expect(c.files.map((f) => f.path)).toEqual(["x.md"]);
    // Everything in the snapshot repository, across all its commits.
    const gitDir = path.join(base, "snapshots", `workspace-${ws.id}.git`);
    const names = execFileSync("git", [`--git-dir=${gitDir}`, "log", "--all", "--name-only", "--format="], { encoding: "utf8" });
    expect(names).toContain("x.md");
    expect(names).not.toMatch(/\.env|id_rsa|\.git\//);
    expect(fs.readFileSync(path.join(root, ".git", "HEAD"), "utf8")).toBe("ref: refs/heads/main\n");
    expect(fs.readdirSync(root)).not.toContain("snapshots");
    await svc.undo(c, ws, guard);
    expect(has("x.md")).toBe(false);
    expect(read(".env")).toBe("SECRET=2"); // untouched by undo
  });

  it("leaves nested repositories out, even one with no commit yet", async () => {
    for (const repo of ["fresh", "older/with-commit"]) {
      fs.mkdirSync(path.join(root, repo), { recursive: true });
      execFileSync("git", ["init", "-q"], { cwd: path.join(root, repo) });
      write(`${repo}/inner.md`, "inner");
    }
    execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "add", "-A"], { cwd: path.join(root, "older/with-commit") });
    execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "x"], {
      cwd: path.join(root, "older/with-commit"),
    });
    const c = await change("write_file", { path: "outside.md" }, () => {
      write("outside.md", "O");
      write("fresh/inner.md", "changed inside a nested repository");
    });
    expect(c.files).toEqual([{ path: "outside.md", status: "added" }]);
    await svc.undo(c, ws, guard);
    expect(has("outside.md")).toBe(false);
    expect(read("fresh/inner.md")).toBe("changed inside a nested repository"); // not covered, never touched
  });

  it("undoes a deleted folder, empty folders included", async () => {
    write("drafts/a.md", "A");
    write("drafts/sub/b.md", "B");
    fs.mkdirSync(path.join(root, "drafts", "empty", "deeper"), { recursive: true });
    const c = await change("delete_path", { path: "drafts" }, () => fs.rmSync(path.join(root, "drafts"), { recursive: true }));
    expect(c.files).toEqual([
      { path: "drafts/a.md", status: "deleted" },
      { path: "drafts/sub/b.md", status: "deleted" },
    ]);
    expect(c.deletedDirs.sort()).toEqual(["drafts", "drafts/empty", "drafts/empty/deeper", "drafts/sub"]);
    await svc.undo(c, ws, guard);
    expect(read("drafts/a.md")).toBe("A");
    expect(read("drafts/sub/b.md")).toBe("B");
    expect(fs.statSync(path.join(root, "drafts", "empty", "deeper")).isDirectory()).toBe(true);
  });

  it("won't undo a delete over a file made since in its place", async () => {
    write("old.md", "old");
    const c = await change("delete_path", { path: "old.md" }, () => fs.rmSync(path.join(root, "old.md")));
    write("old.md", "new work");
    await expect(svc.undo(c, ws, guard)).rejects.toThrow(/changed after this change/);
    expect(read("old.md")).toBe("new work");
  });

  it("records nothing when a change changed nothing", async () => {
    const { recorded } = await svc.around(ws, guard, "write_file", { path: "keep.md" }, async () => write("keep.md", "keep"));
    expect(recorded).toBeNull();
  });

  it("turns snapshots off for a workspace that is too large", async () => {
    const before = SNAPSHOT_LIMITS.files;
    SNAPSHOT_LIMITS.files = 1;
    try {
      expect(await svc.status(ws)).toEqual({ available: false, reason: "the workspace is too large for snapshots" });
      const { result, recorded } = await svc.around(ws, guard, "write_file", { path: "y.md" }, async () => (write("y.md", "Y"), "ran"));
      expect(result).toBe("ran");
      expect(recorded).toBeNull();
    } finally {
      SNAPSHOT_LIMITS.files = before;
    }
  });
});
