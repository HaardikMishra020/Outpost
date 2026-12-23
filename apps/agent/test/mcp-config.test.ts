/** mcp.json: what the server accepts, and what stops it from starting. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { loadMcpConfig } from "../src/mcp-config.js";

const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-mcpcfg-")));
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

const write = (body: unknown) => {
  const file = path.join(dir, `mcp-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(file, typeof body === "string" ? body : JSON.stringify(body));
  return file;
};
const server = (over: Record<string, unknown> = {}) => ({
  servers: { git: { label: "Git", command: "bin/tool.exe", tools: { git_status: { repoPaths: ["repo_path"] } }, ...over } },
});

describe("mcp.json", () => {
  it("is optional", () => {
    expect(loadMcpConfig(path.join(dir, "missing.json"))).toEqual([]);
  });

  it("resolves commands next to the file and notices when one is not installed", () => {
    const [d] = loadMcpConfig(write(server()));
    expect(d).toMatchObject({ id: "git", label: "Git", command: path.join(dir, "bin", "tool.exe"), installed: false });
    expect(d!.tools.git_status).toMatchObject({ repoPaths: ["repo_path"], writes: false, output: "text" });
    fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
    fs.writeFileSync(path.join(dir, "bin", "tool.exe"), "");
    expect(loadMcpConfig(write(server()))[0]!.installed).toBe(true);
  });

  it("picks per-platform commands and environment values", () => {
    const [d] = loadMcpConfig(write(server({ command: { windows: "w/x.exe", posix: "p/x" }, env: { A: { windows: "NUL", posix: "/dev/null" }, B: "1" } })));
    const win = process.platform === "win32";
    expect(d!.command).toBe(path.join(dir, win ? "w/x.exe" : "p/x"));
    expect(d!.env).toEqual({ A: win ? "NUL" : "/dev/null", B: "1" });
  });

  it("refuses what it should, so the server does not start with a broken policy", () => {
    const bad: [unknown, RegExp][] = [
      ["{ not json", /not valid JSON/],
      [server({ command: "npx" }), /fetches packages at run time/],
      [server({ command: "uvx.exe" }), /fetches packages at run time/],
      [server({ tools: {} }), /at least one tool/],
      [server({ tools: { git_commit: { repoPaths: ["repo_path"], writes: true } } }), /not supported/],
      [server({ tools: { git_status: { repoPaths: ["repo_path"], typo: [] } } }), /typo/],
      [server({ surprise: 1 }), /surprise/],
      [server({ env: { "bad-name": "1" } }), /env/],
      [{ servers: { "Bad Id": server().servers.git } }, /lowercase/],
    ];
    for (const [body, msg] of bad) expect(() => loadMcpConfig(write(body)), JSON.stringify(body).slice(0, 80)).toThrow(msg);
  });

  it("accepts the repository's own mcp.json", () => {
    const defs = loadMcpConfig(path.resolve(import.meta.dirname, "..", "..", "..", "mcp.json"));
    expect(defs.map((d) => d.id)).toEqual(["git"]);
    expect(Object.keys(defs[0]!.tools)).toContain("git_status");
    expect(Object.keys(defs[0]!.tools)).not.toContain("git_commit");
  });
});
