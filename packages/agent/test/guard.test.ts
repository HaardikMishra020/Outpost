import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PathGuard } from "../src/guard.js";
import { createFolderTool, listFolderTool } from "../src/tools.js";

const isWindows = process.platform === "win32";
let base: string;
let root: string;
let outside: string;
let guard: PathGuard;

beforeAll(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-guard-")));
  root = path.join(base, "sandbox");
  outside = path.join(base, "outside");
  fs.mkdirSync(root);
  fs.mkdirSync(outside);
  // A link inside the sandbox that points out of it. "junction" needs no admin rights on Windows.
  fs.symlinkSync(outside, path.join(root, "link-out"), isWindows ? "junction" : "dir");
  guard = await PathGuard.create(root);
});

afterAll(() => fs.rmSync(base, { recursive: true, force: true }));

describe("PathGuard allows", () => {
  it.each(["Research", "reports/2026", "./notes", "a b-c_d.v2", "Résumé"])("%s", async (p) => {
    const r = await guard.check(p);
    expect(r.ok).toBe(true);
  });

  it("an absolute path inside the folder", async () => {
    expect((await guard.check(path.join(root, "Research"))).ok).toBe(true);
  });
});

describe("PathGuard refuses", () => {
  it.each([
    ["parent escape", "../outside"],
    ["deep escape", "a/../../outside"],
    ["absolute outside", "/etc"],
    ["through a link", "link-out/new"],
    ["the link itself", "link-out"],
    ["secret file", ".env"],
    ["secret variant", "config/.env.local"],
    ["git folder", ".git/hooks"],
    ["key file", "certs/server.pem"],
    ["ssh folder", ".ssh"],
    ["null byte", "a\0b"],
    ["empty", ""],
    ["reserved device name", "CON"],
    ["reserved with extension", "nul.txt"],
    ["odd characters", "a;rm -rf"],
  ])("%s (%s)", async (_label, p) => {
    const r = await guard.check(p);
    expect(r.ok).toBe(false);
  });

  it.runIf(isWindows).each([
    ["other drive", "Z:\\x"],
    ["drive-relative", "C:foo"],
    ["UNC path", "\\\\server\\share"],
    ["device path", "\\\\?\\C:\\Windows"],
    ["alternate data stream", "notes.txt:hidden"],
    ["trailing dot", "folder."],
    ["Windows folder", "C:\\Windows\\outpost"],
  ])("%s (%s)", async (_label, p) => {
    const r = await guard.check(p);
    expect(r.ok).toBe(false);
  });

  it.runIf(isWindows)("the same folder in different case is still inside", async () => {
    expect((await guard.check(path.join(root.toUpperCase(), "x"))).ok).toBe(true);
  });
});

describe("PathGuard.create", () => {
  it("refuses a drive or file-system root", async () => {
    await expect(PathGuard.create(path.parse(root).root)).rejects.toThrow();
  });
  it("refuses a relative root", async () => {
    await expect(PathGuard.create("sandbox")).rejects.toThrow();
  });
});

describe("create_folder tool (called directly, with no AI involved)", () => {
  const run = (p: string) => createFolderTool(guard).run({ path: p });

  it("creates a folder inside the sandbox", async () => {
    const res = await run("Research");
    expect(res.ok).toBe(true);
    expect(fs.existsSync(path.join(root, "Research"))).toBe(true);
  });

  it.each(["../escaped", "link-out/escaped"])("blocks %s and creates nothing outside", async (p) => {
    const res = await run(p);
    expect(res.ok).toBe(false);
    expect(fs.existsSync(path.join(base, "escaped"))).toBe(false);
    expect(fs.existsSync(path.join(outside, "escaped"))).toBe(false);
  });

  it("does not leak local paths in what goes back to the AI", async () => {
    const res = await run("nested/deeper");
    expect(res.ok).toBe(true);
    expect(res.text).not.toContain(base);
  });
});

describe("list_folder tool", () => {
  it("hides protected names and refuses escapes", async () => {
    fs.writeFileSync(path.join(root, ".env"), "SECRET=1");
    fs.writeFileSync(path.join(root, "readme.txt"), "hi");
    const tool = listFolderTool(guard);
    const res = await tool.run({ path: "." });
    expect(res.ok).toBe(true);
    expect(res.text).toContain("readme.txt");
    expect(res.text).not.toContain(".env");
    expect((await tool.run({ path: "link-out" })).ok).toBe(false);
  });
});
