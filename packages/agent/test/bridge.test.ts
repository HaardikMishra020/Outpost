/**
 * The MCP bridge against the real, locally installed Filesystem MCP server.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PathGuard } from "../src/guard.js";
import { FilesystemBridge, OFFERED_TOOLS, filesystemServer } from "../src/mcp/filesystem.js";
import { redactSecrets, relativizePaths } from "../src/mcp/sanitize.js";
import type { AgentTool } from "../src/tools.js";

const isWindows = process.platform === "win32";
let base: string;
let root: string;
let outside: string;
let bridge: FilesystemBridge;
let tools: Map<string, AgentTool>;
const logs: string[] = [];

const tool = (name: string) => {
  const t = tools.get(name);
  if (!t) throw new Error(`tool ${name} not offered`);
  return t;
};
/** Every output the AI could see must be free of the local folder's name, in any spelling. */
const noLeak = <T,>(value: T): T => {
  const s = JSON.stringify(value);
  const unique = path.basename(base);
  if (s.includes(unique)) throw new Error(`local path leaked: ${s.slice(0, 300)}`);
  return value;
};
const run = async (name: string, args: Record<string, unknown>) => {
  const t = tool(name);
  const parsed = t.input.safeParse(args);
  if (!parsed.success) return { ok: false, text: `invalid: ${parsed.error.message}` };
  return noLeak(await t.run(parsed.data));
};
// Subjects (absolute paths for the admins' rules) stay on the agent: only the rest is shown or sent.
const preview = async (name: string, args: Record<string, unknown>) => {
  const p = await tool(name).preview!(args);
  if (p.ok) delete p.subjects;
  return noLeak(p);
};

beforeAll(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-bridge-")));
  root = path.join(base, "sandbox");
  outside = path.join(base, "outside");
  fs.mkdirSync(path.join(root, "docs"), { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(root, "docs", "notes.md"), "# Notes\n\nline one\nline two\n");
  fs.writeFileSync(path.join(root, ".env"), "AI_GATEWAY_KEY=air_abcdefghijklmnop1234\n");
  fs.writeFileSync(path.join(root, "config.txt"), "user=sneha\napi_key=supersecretvalue123\n-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
  fs.writeFileSync(path.join(outside, "secret.txt"), "outside data");
  fs.symlinkSync(outside, path.join(root, "link-out"), isWindows ? "junction" : "dir");

  const guard = await PathGuard.create(root);
  // The file types allowed before step 8, to keep checking that a narrowed list is enforced.
  const narrowed = { writeExtensions: ["txt", "md", "csv", "tsv", "json", "yaml", "yml", "xml", "log"], maxWriteBytes: 1_000_000 };
  bridge = new FilesystemBridge(filesystemServer(guard.root, (l) => logs.push(l)), guard, narrowed);
  tools = new Map((await bridge.tools()).map((t) => [t.name, t]));
}, 30_000);

afterAll(async () => {
  await bridge?.close();
  fs.rmSync(base, { recursive: true, force: true });
});

describe("tool offer", () => {
  it("offers exactly the allow-listed tools", () => {
    expect([...tools.keys()].sort()).toEqual([...OFFERED_TOOLS].sort());
  });
  it.each(["delete_file", "delete_directory", "list_allowed_directories", "read_media_file", "read_file"])("does not offer %s", (n) => {
    expect(tools.has(n)).toBe(false);
  });
  it("marks writes and reads correctly", () => {
    expect(tool("write_file").writes).toBe(true);
    expect(tool("move_file").writes).toBe(true);
    expect(tool("read_text_file").writes).toBe(false);
    expect(tool("search_files").writes).toBe(false);
  });
  it("hides edit_file's dryRun from the AI and refuses unknown arguments", () => {
    expect(tool("edit_file").input.safeParse({ path: "a.md", edits: [], dryRun: true }).success).toBe(false);
    expect(tool("read_text_file").input.safeParse({ path: "a.md", extra: 1 }).success).toBe(false);
    expect(tool("read_text_file").input.safeParse({}).success).toBe(false);
  });
});

describe("reads", () => {
  it("reads a file inside the folder", async () => {
    const r = await run("read_text_file", { path: "docs/notes.md" });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("line one");
  });

  it("lists without protected names and without local paths", async () => {
    const r = await run("list_directory", { path: "." });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("docs");
    expect(r.text).not.toContain(".env");
    expect(r.text).toMatch(/protected entr(y|ies) hidden/);
    expect(r.text).not.toContain(path.basename(base));
  });

  it("hides protected names in the tree", async () => {
    const r = await run("directory_tree", { path: "." });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("notes.md");
    expect(r.text).not.toContain(".env");
  });

  it("search results carry no local paths or protected names", async () => {
    const r = await run("search_files", { path: ".", pattern: "**/*" });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("notes.md");
    expect(r.text).not.toContain(path.basename(base));
    expect(r.text).not.toContain(".env");
    expect(r.text).not.toContain("outside data");
  });

  it("redacts secrets in file contents", async () => {
    const r = await run("read_text_file", { path: "config.txt" });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("user=sneha");
    expect(r.text).not.toContain("supersecretvalue123");
    expect(r.text).not.toContain("MIIB");
    expect(r.text).toMatch(/secrets? redacted/);
  });

  it.each([
    ["the .env file", { path: ".env" }],
    ["a parent escape", { path: "../outside/secret.txt" }],
    ["a link out", { path: "link-out/secret.txt" }],
    ["an absolute outside path", { path: "<OUTSIDE>/secret.txt" }],
  ])("refuses to read %s", async (_l, args) => {
    const r = await run("read_text_file", { path: args.path.replace("<OUTSIDE>", outside) });
    expect(r.ok).toBe(false);
    expect(r.text).not.toContain("outside data");
  });

  it("refuses any bad path in read_multiple_files", async () => {
    const r = await run("read_multiple_files", { paths: ["docs/notes.md", "../outside/secret.txt"] });
    expect(r.ok).toBe(false);
    expect(r.text).not.toContain("outside data");
  });

  it.each([["../**"], ["C:/Windows/*"], ["/etc/*"]])("refuses the search pattern %s", async (pattern) => {
    const r = await run("search_files", { path: ".", pattern });
    expect(r.ok).toBe(false);
  });

  it("refuses files over the read limit", async () => {
    fs.writeFileSync(path.join(root, "big.txt"), "x".repeat(2_100_000));
    const r = await run("read_text_file", { path: "big.txt" });
    expect(r.ok).toBe(false);
    expect(r.text).toMatch(/larger than/);
  });
});

describe("write previews (what the approval card shows)", () => {
  it("new file: shows the content", async () => {
    const p = await preview("write_file", { path: "docs/new.md", content: "hello" });
    expect(p).toMatchObject({ ok: true, action: "Create file", target: path.join("docs", "new.md"), detail: "hello" });
    expect(fs.existsSync(path.join(root, "docs", "new.md"))).toBe(false); // preview writes nothing
  });

  it("existing file: warns about the overwrite and shows a diff", async () => {
    const p = await preview("write_file", { path: "docs/notes.md", content: "# Notes\n\nline one\nline 2\n" });
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.action).toBe("Overwrite file");
    expect(p.warning).toMatch(/Replaces the whole existing file/);
    expect(p.detail).toContain("-line two");
    expect(p.detail).toContain("+line 2");
  });

  it("edit: shows the server's dry-run diff and changes nothing", async () => {
    const before = fs.readFileSync(path.join(root, "docs", "notes.md"), "utf8");
    const p = await preview("edit_file", { path: "docs/notes.md", edits: [{ oldText: "line two", newText: "line TWO" }] });
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.detail).toContain("+line TWO");
    expect(p.detail).not.toContain(path.basename(base));
    expect(fs.readFileSync(path.join(root, "docs", "notes.md"), "utf8")).toBe(before);
  });

  it("edit that does not match: refused before anyone is asked", async () => {
    const p = await preview("edit_file", { path: "docs/notes.md", edits: [{ oldText: "not in the file", newText: "x" }] });
    expect(p.ok).toBe(false);
  });

  it("move: refused when the destination exists", async () => {
    const p = await preview("move_file", { source: "docs/notes.md", destination: "config.txt" });
    expect(p).toMatchObject({ ok: false });
  });

  it.each([
    ["a script", { path: "run.ps1", content: "Remove-Item C:\\ -Recurse" }],
    ["a web page script", { path: "index.php", content: "<?php system($_GET['c']);" }],
    ["no extension", { path: "Makefile", content: "x" }],
    ["a protected name", { path: ".env", content: "X=1" }],
    ["outside", { path: "../outside/x.txt", content: "x" }],
    ["through a link", { path: "link-out/x.txt", content: "x" }],
  ])("write refused for %s", async (_l, args) => {
    const p = await preview("write_file", args);
    expect(p.ok).toBe(false);
    const r = await run("write_file", args);
    expect(r.ok).toBe(false);
  });

  it("refuses renaming a text file into a script", async () => {
    const p = await preview("move_file", { source: "docs/notes.md", destination: "docs/notes.bat" });
    expect(p.ok).toBe(false);
  });

  it("refuses content over the size limit", async () => {
    const p = await preview("write_file", { path: "big2.txt", content: "x".repeat(1_000_001) });
    expect(p.ok).toBe(false);
  });

  it("refuses changing the allowed folder itself", async () => {
    const p = await preview("move_file", { source: ".", destination: "../moved" });
    expect(p.ok).toBe(false);
  });
});

describe("writes", () => {
  it("creates, edits, appends, copies and moves inside the folder", async () => {
    expect((await run("create_directory", { path: "work/2027" })).ok).toBe(true);
    expect((await run("write_file", { path: "work/2027/plan.md", content: "draft\n" })).ok).toBe(true);
    expect((await run("edit_file", { path: "work/2027/plan.md", edits: [{ oldText: "draft", newText: "final" }] })).ok).toBe(true);
    expect((await run("append_file", { path: "work/2027/plan.md", content: "more\n" })).ok).toBe(true);
    expect(fs.readFileSync(path.join(root, "work", "2027", "plan.md"), "utf8")).toBe("final\nmore\n");
    expect((await run("copy_file", { source: "work/2027/plan.md", destination: "work/plan-copy.md" })).ok).toBe(true);
    expect((await run("move_file", { source: "work/plan-copy.md", destination: "work/plan-old.md" })).ok).toBe(true);
    expect(fs.existsSync(path.join(root, "work", "plan-old.md"))).toBe(true);
  });

  it("error messages from the server carry no local paths", async () => {
    const r = await run("read_text_file", { path: "docs/missing.md" });
    expect(r.ok).toBe(false);
    expect(r.text).not.toContain(path.basename(base));
    expect(r.text.toLowerCase()).not.toContain(root.toLowerCase());
  });

  it("nothing was ever written outside the folder", () => {
    expect(fs.readdirSync(outside)).toEqual(["secret.txt"]);
    expect(fs.readdirSync(base).sort()).toEqual(["outside", "sandbox"]);
  });
});

describe("restart", () => {
  it("restarts the MCP server after it stops", async () => {
    await (bridge as unknown as { server: { kill(): Promise<void> } }).server.kill();
    const r = await run("list_directory", { path: "docs" });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("notes.md");
  });
});

describe("sanitize helpers", () => {
  it("relativizes every spelling of the root", () => {
    const root = "C:\\OutpostSandbox";
    const t = relativizePaths("a C:\\OutpostSandbox\\x b C:/OutpostSandbox/y c c:\\outpostsandbox d C:\\OutpostSandboxOther", root);
    if (isWindows) expect(t).toBe("a x b y c . d C:\\OutpostSandboxOther");
  });
  it("redacts common secret shapes", () => {
    const { text, redacted } = redactSecrets(
      "password: hunter2\nAWS AKIAABCDEFGHIJKLMNOP\ntoken=\"abc def\"\nghp_abcdefghijklmnopqrstuvwxyz0123456789\nnormal text",
    );
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(text).not.toContain("abc def");
    expect(text).not.toContain("ghp_abcdef");
    expect(text).toContain("normal text");
    expect(redacted).toBe(4);
  });
});
