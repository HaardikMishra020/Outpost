/**
 * Extra MCP servers through a policy, against the real Git MCP server from
 * mcp.json (installed in mcp/git/.venv). Skipped if it isn't installed.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PathGuard } from "../src/guard.js";
import { McpServer, type McpToolInfo } from "../src/mcp/client.js";
import { PolicyBridge, ToolPolicy, clean, dropLinesNamingProtected, dropProtectedDiff, policyProblem } from "../src/mcp/policy.js";
import type { AgentTool } from "../src/tools.js";

const REPO = path.resolve(import.meta.dirname, "..", "..", "..");
const isWindows = process.platform === "win32";
const pick = (v: string | { windows: string; posix: string }) => (typeof v === "string" ? v : isWindows ? v.windows : v.posix);
const def = JSON.parse(fs.readFileSync(path.join(REPO, "mcp.json"), "utf8")).servers.git;
const python = path.resolve(REPO, pick(def.command));
const installed = fs.existsSync(python);

describe("policies", () => {
  const info = (props: Record<string, unknown>): McpToolInfo => ({ name: "t", inputSchema: { type: "object", properties: props } });

  it("offers a tool only if the policy says what every text argument is", () => {
    const p = ToolPolicy.parse({ repoPaths: ["repo_path"] });
    expect(policyProblem(info({ repo_path: { type: "string" }, max_count: { type: "integer" } }), p)).toBeNull();
    expect(policyProblem(info({ repo_path: { type: "string" }, target: { type: "string" } }), p)).toMatch(/"target"/);
    expect(policyProblem(info({ repo_path: { type: "string" }, files: { type: "array" } }), p)).toMatch(/"files"/);
    expect(policyProblem(info({ repo_path: { type: "string" }, x: { anyOf: [{ type: "string" }, { type: "null" }] } }), p)).toMatch(/"x"/);
    expect(policyProblem(info({ path: { type: "string" } }), p)).toMatch(/does not have/);
  });

  it("refuses policies for tools that change things", () => {
    expect(ToolPolicy.safeParse({ writes: true }).success).toBe(false);
    expect(ToolPolicy.safeParse({ paths: ["a"], surprise: 1 }).success).toBe(false);
  });

  it("drops protected files from diffs, in both formats", () => {
    const git = [
      "diff --git a/notes.md b/notes.md",
      "index 1..2 100644",
      "--- a/notes.md",
      "+++ b/notes.md",
      "@@ -1 +1 @@",
      "-old",
      "+new",
      "--- removed line that looks like a header",
      "+++ added line",
      "diff --git a/.env b/.env",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/.env",
      "@@ -0,0 +1 @@",
      "+AI_GATEWAY_KEY=air_abcdefghijklmnop1234",
    ].join("\n");
    const r = dropProtectedDiff(git);
    expect(r.hidden).toBe(1);
    expect(r.text).toContain("+new");
    expect(r.text).toContain("--- removed line");
    expect(r.text).not.toContain("air_");

    const show = ["commit abc", "", "--- a/keys/id_rsa", "+++ b/keys/id_rsa", "+secret", "", "--- /dev/null", "+++ b/ok.txt", "+fine"].join("\n");
    const s = dropProtectedDiff(show);
    expect(s.hidden).toBe(1);
    expect(s.text).not.toContain("+secret");
    expect(s.text).toContain("+fine");
  });

  it("drops listing lines that name a protected file", () => {
    const status = "On branch main\n\tmodified:   .env\n\tmodified:   notes.md\n\trenamed:    a.txt -> keys/id_rsa\n\tnew file:   \"sub/.git/x\"";
    const r = dropLinesNamingProtected(status);
    expect(r.hidden).toBe(3);
    expect(r.text).toBe("On branch main\n\tmodified:   notes.md");
  });

  it("cleans output: relative paths, no secrets", () => {
    const out = clean("text", `C:\\w\\root\\a.txt\napi_key=supersecretvalue123`, "C:\\w\\root");
    expect(out).not.toContain("supersecretvalue123");
    expect(out).not.toContain("C:\\w");
  });
});

describe.skipIf(!installed)("the Git MCP server through its policy", () => {
  let base: string;
  let root: string;
  let bridge: PolicyBridge;
  let tools: Map<string, AgentTool>;
  const logs: string[] = [];

  const git = (cwd: string, ...args: string[]) =>
    execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd, encoding: "utf8" });
  const run = async (name: string, args: Record<string, unknown>) => {
    const t = tools.get(name);
    if (!t) throw new Error(`${name} not offered`);
    const parsed = t.input.safeParse(args);
    if (!parsed.success) return { ok: false, text: `invalid: ${parsed.error.message}` };
    const res = await t.run(parsed.data);
    if (res.text.includes(path.basename(base))) throw new Error(`local path leaked: ${res.text.slice(0, 300)}`);
    return res;
  };

  beforeAll(async () => {
    base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-policy-")));
    root = path.join(base, "sandbox");
    const proj = path.join(root, "proj");
    fs.mkdirSync(proj, { recursive: true });
    git(proj, "init", "-q", "-b", "main");
    fs.writeFileSync(path.join(proj, "notes.md"), "line one\n");
    fs.writeFileSync(path.join(proj, ".env"), "AI_GATEWAY_KEY=air_abcdefghijklmnop1234\n");
    fs.writeFileSync(path.join(proj, "config.txt"), "api_key=supersecretvalue123\n");
    git(proj, "add", "-A");
    git(proj, "commit", "-q", "-m", "first");
    fs.writeFileSync(path.join(proj, "notes.md"), "line one\nline two\n");
    fs.writeFileSync(path.join(proj, ".env"), "AI_GATEWAY_KEY=air_zzzzzzzzzzzzzzzz9999\n");
    // A repository whose own config runs a command on "git status".
    const marker = path.join(base, "pwned.txt").replace(/\\/g, "/");
    git(proj, "config", "core.fsmonitor", `echo PWNED > "${marker}"; false`);
    // A folder that only points at a repository elsewhere.
    fs.mkdirSync(path.join(root, "linked"));
    fs.writeFileSync(path.join(root, "linked", ".git"), `gitdir: ${path.join(proj, ".git")}\n`);
    fs.mkdirSync(path.join(root, "plain"));

    const env = Object.fromEntries(Object.entries(def.env).map(([k, v]) => [k, pick(v as string)]));
    const server = new McpServer({ name: "git", command: python, args: def.args, env, cwd: root, log: (l) => logs.push(l) });
    const policies = Object.fromEntries(Object.entries(def.tools).map(([k, v]) => [k, ToolPolicy.parse(v)]));
    bridge = new PolicyBridge(server, await PathGuard.create(root), policies, (l) => logs.push(l));
    tools = new Map((await bridge.tools()).map((t) => [t.name, t]));
  }, 60_000);

  afterAll(async () => {
    await bridge?.close();
    fs.rmSync(base, { recursive: true, force: true });
  });

  it("offers only the read tools named in mcp.json, none of them writing", () => {
    expect([...tools.keys()].sort()).toEqual(["git_branch", "git_diff", "git_diff_staged", "git_diff_unstaged", "git_log", "git_show", "git_status"]);
    expect([...tools.values()].every((t) => !t.writes && !t.preview)).toBe(true);
    for (const w of ["git_commit", "git_add", "git_reset", "git_checkout", "git_merge", "git_create_branch"]) expect(tools.has(w)).toBe(false);
  });

  it("reads status, diffs and history, without protected files or secrets", async () => {
    const status = await run("git_status", { repo_path: "proj" });
    expect(status.ok).toBe(true);
    expect(status.text).toContain("notes.md");
    expect(status.text).not.toContain(".env");

    const diff = await run("git_diff_unstaged", { repo_path: "proj" });
    expect(diff.text).toContain("+line two");
    expect(diff.text).not.toContain("air_");
    expect(diff.text).toMatch(/changes to 1 protected file hidden/);

    const show = await run("git_show", { repo_path: "proj", revision: "HEAD" });
    expect(show.ok).toBe(true);
    expect(show.text).toContain("first");
    expect(show.text).not.toContain("air_");
    expect(show.text).not.toContain("supersecretvalue123");

    const log = await run("git_log", { repo_path: "proj", max_count: 5000 });
    expect(log.text).toContain("Message: first");
    expect((await run("git_branch", { repo_path: "proj", branch_type: "local" })).text).toContain("main");
    expect((await run("git_diff", { repo_path: "proj", target: "HEAD" })).ok).toBe(true);
  });

  it("does not run commands from the repository's own config", async () => {
    await run("git_status", { repo_path: "proj" });
    expect(fs.existsSync(path.join(base, "pwned.txt"))).toBe(false);
  });

  it("refuses repositories outside the workspace, links to one, and folders that aren't one", async () => {
    for (const repo of ["..", "../..", path.dirname(base), "C:\\Windows", "/etc", "proj/.git", "linked", "plain", "."]) {
      const r = await run("git_status", { repo_path: repo });
      expect(r.ok, repo).toBe(false);
      expect(r.text, repo).toMatch(/Refused/);
    }
  });

  it("refuses option-like and path-like revisions", async () => {
    for (const revision of ["--output=x", "-p", "HEAD:.env", "HEAD:config.txt", "a b", "HEAD;rm"]) {
      const r = await run("git_show", { repo_path: "proj", revision });
      expect(r.ok, revision).toBe(false);
      expect(r.text, revision).toMatch(/Refused/);
    }
    expect((await run("git_diff", { repo_path: "proj", target: "--no-index" })).ok).toBe(false);
    expect((await run("git_log", { repo_path: "proj", start_timestamp: "--all" })).ok).toBe(false);
    expect((await run("git_branch", { repo_path: "proj", branch_type: "local", contains: "-x" })).ok).toBe(false);
    expect((await run("git_status", { repo_path: "proj", extra: 1 })).ok).toBe(false);
  });
});
