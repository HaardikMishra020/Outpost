/** The delete tool: what it removes, and everything it refuses. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { deleteTool } from "../src/delete.js";
import { PathGuard } from "../src/guard.js";

let base: string;
let root: string;
let tool: ReturnType<typeof deleteTool>;
const limits = { writeExtensions: ["md", "txt"], maxFiles: 3 };

const write = (p: string, text = "x") => {
  fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true });
  fs.writeFileSync(path.join(root, p), text);
};
const has = (p: string) => fs.existsSync(path.join(root, p));

beforeEach(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-del-")));
  root = path.join(base, "ws");
  fs.mkdirSync(root);
  fs.mkdirSync(path.join(base, "outside"));
  fs.writeFileSync(path.join(base, "outside", "keep.md"), "outside");
  tool = deleteTool(await PathGuard.create(root), limits);
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

describe("delete_path", () => {
  it("deletes a file after showing its content", async () => {
    write("notes/old.md", "old notes\napi_key = sk-abcdefghijklmnopqrstuvwxyz0123");
    const p = await tool.preview!({ path: "notes/old.md" });
    expect(p).toMatchObject({ ok: true, action: "Delete file", target: "notes/old.md" });
    expect((p as any).detail).toContain("old notes");
    expect((p as any).detail).not.toContain("sk-abc");
    expect(await tool.run({ path: "notes/old.md" })).toEqual({ ok: true, text: "Deleted file: notes/old.md" });
    expect(has("notes/old.md")).toBe(false);
    expect(has("notes")).toBe(true);
  });

  it("deletes a folder with everything in it, listing what goes", async () => {
    write("drafts/a.md");
    write("drafts/sub/b.txt");
    fs.mkdirSync(path.join(root, "drafts", "empty"));
    const p = await tool.preview!({ path: "drafts" });
    expect(p).toMatchObject({ ok: true, action: "Delete folder", target: "drafts", warning: "Deletes 2 files and 2 folders inside it." });
    expect((p as any).detail.split("\n").sort()).toEqual(["drafts/a.md", "drafts/sub/b.txt"]);
    expect((await tool.run({ path: "drafts" })).ok).toBe(true);
    expect(has("drafts")).toBe(false);
  });

  it("refuses anything a snapshot would not fully cover, or that is outside", async () => {
    write("keep.md");
    write("secret/.env", "S=1");
    write("secret/a.md");
    write("pics/a.png");
    write("pics/b.md");
    write("big/1.md");
    write("big/2.md");
    write("big/3.md");
    write("big/4.md");
    write("tool.exe");
    fs.symlinkSync(path.join(base, "outside"), path.join(root, "link"), "junction");
    fs.mkdirSync(path.join(root, "haslink"));
    fs.symlinkSync(path.join(base, "outside"), path.join(root, "haslink", "out"), "junction");
    const refused = async (p: string, why: RegExp) => {
      const pre = await tool.preview!({ path: p });
      expect(pre.ok, p).toBe(false);
      expect((pre as any).reason, p).toMatch(why);
      const res = await tool.run({ path: p });
      expect(res.ok, p).toBe(false);
    };
    await refused(".", /workspace folder itself/);
    await refused("missing.md", /does not exist/);
    await refused("../outside/keep.md", /outside/);
    await refused(path.join(base, "outside", "keep.md"), /outside/);
    await refused("link", /link/);
    await refused("haslink", /link/);
    await refused("secret", /protected/);
    await refused("secret/.env", /protected/);
    await refused("pics", /type the agent may not change/);
    await refused("tool.exe", /may not be changed/);
    await refused("big", /more than 3 files/);
    expect(fs.readFileSync(path.join(base, "outside", "keep.md"), "utf8")).toBe("outside");
    for (const p of ["keep.md", "secret/.env", "pics/a.png", "big/4.md", "tool.exe", "haslink"]) expect(has(p), p).toBe(true);
  });

  it("checks again when it runs, so a change after the approval card is caught", async () => {
    write("drafts/a.md");
    expect((await tool.preview!({ path: "drafts" })).ok).toBe(true);
    write("drafts/.env", "S=1"); // appears while the approval is open
    expect((await tool.run({ path: "drafts" })).ok).toBe(false);
    expect(has("drafts/a.md")).toBe(true);
  });
});
