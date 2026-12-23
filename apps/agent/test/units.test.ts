import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PathGuard, RuleSet } from "@outpost/agent";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { certExpiry, enrol, loadIdentity, saveIdentity } from "../src/identity.js";
import { listFiles, readFile } from "../src/files.js";
import { effectiveMode } from "../src/tasks.service.js";
import { AiRelayService } from "../src/ai-relay.service.js";
import { WorkspaceError, WorkspacesService, type Workspace } from "../src/workspaces.service.js";

const tmp = () => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-agent-")));
const refusal = async (p: Promise<unknown>) => {
  const err = await p.catch((e) => e);
  expect(err).toBeInstanceOf(WorkspaceError);
  return (err as WorkspaceError).message;
};

describe("workspaces on the agent", () => {
  const setup = async (opts: { roots?: string[]; writeExtensions?: string[]; commandSandbox?: string } = {}) => {
    const base = tmp();
    const root = path.join(base, "root");
    fs.mkdirSync(path.join(root, "a", "b"), { recursive: true });
    fs.mkdirSync(path.join(root, ".git"));
    fs.mkdirSync(path.join(base, "outside"));
    fs.writeFileSync(path.join(root, "file.txt"), "x");
    fs.symlinkSync(path.join(base, "outside"), path.join(root, "link-out"), "junction");
    const svc = new WorkspacesService({
      workspaceRoots: opts.roots ?? [root],
      mcpFilesystem: false,
      mcpConfig: path.join(base, "no-mcp.json"),
      writeExtensions: opts.writeExtensions ?? ["md", "txt"],
      commandSandbox: opts.commandSandbox ?? "off",
      commandHosts: ["pypi.org", ".pythonhosted.org"],
      commandMaxSeconds: 60,
      taskLimitCaps: { steps: 50, tokens: 1_000_000, minutes: 30 },
      floor: [path.join(base, "outpost")],
      secretsAllowed: [],
      shell: "off",
      commandHome: base,
      systemSnapshots: [],
    } as any, { onChange() {}, set: new RuleSet([]) } as any);
    await svc.onModuleInit();
    return { base, root, svc };
  };
  const def = (over: Partial<Workspace> & { id: number; path: string }): Workspace => ({
    name: `w${over.id}`,
    mode: "write",
    writeExtensions: null,
    mcpServers: [],
    maxMode: "risky",
    commands: false,
    commandHosts: [],
    taskLimits: null,
    archived: false,
    ...over,
  });

  it("accepts only existing folders inside a root, refusing links out and protected names", async () => {
    const { base, root, svc } = await setup();
    expect(await svc.checkPath(path.join(root, "a", "b"))).toBe(path.join(root, "a", "b"));
    expect(await svc.checkPath(root)).toBe(root);
    expect(await refusal(svc.checkPath(path.join(base, "outside")))).toMatch(/outside what this server lets Outpost reach/);
    expect(await refusal(svc.checkPath(path.join(root, "link-out")))).toMatch(/outside what this server/);
    expect(await refusal(svc.checkPath(path.join(root, "a", "..", "..", "outside")))).toMatch(/outside what/);
    expect(await refusal(svc.checkPath(path.join(root, ".git")))).toMatch(/protected/);
    expect(await refusal(svc.checkPath(path.join(root, "missing")))).toMatch(/does not exist/);
    expect(await refusal(svc.checkPath(path.join(root, "file.txt")))).toMatch(/not a folder/);
    expect(await refusal(svc.checkPath("a/b"))).toMatch(/full path/);
    expect(await refusal(svc.checkPath(path.parse(root).root))).toMatch(/root/);
  });

  it("checks what the gateway wants to save: file types within its list, MCP servers from its mcp.json", async () => {
    const { root, svc } = await setup();
    // A server that allows any type ("*", the default): a workspace may narrow it to any list.
    const any = (await setup({ writeExtensions: ["*"] })).svc;
    expect(any.checkExtensions(["py", ".Conf"])).toEqual(["py", "conf"]);
    expect(() => svc.checkExtensions(["*"])).toThrow(/does not allow/);
    expect(await svc.check({ path: path.join(root, "a"), writeExtensions: [".MD"], mcpServers: [] })).toEqual({
      path: path.join(root, "a"),
      writeExtensions: ["md"],
      mcpServers: [],
      commands: false,
      commandHosts: [],
      taskLimits: null,
    });
    expect(await svc.check({ writeExtensions: null, mcpServers: [] })).toEqual({
      path: null,
      writeExtensions: null,
      mcpServers: [],
      commands: false,
      commandHosts: [],
      taskLimits: null,
    });
    expect(await refusal(svc.check({ writeExtensions: ["md", "exe"], mcpServers: [] }))).toMatch(/exe/);
    expect(await refusal(svc.check({ writeExtensions: [], mcpServers: [] }))).toMatch(/at least one/);
    expect(await refusal(svc.check({ writeExtensions: null, mcpServers: ["shell"] }))).toMatch(/mcp\.json/);
  });

  it("keeps task limits within the agent's caps", async () => {
    const { svc } = await setup();
    const check = (taskLimits: unknown) => svc.check({ writeExtensions: null, mcpServers: [], taskLimits: taskLimits as any });
    expect((await check({ steps: 40, tokens: 800_000, minutes: 30 })).taskLimits).toEqual({ steps: 40, tokens: 800_000, minutes: 30 });
    expect(await refusal(check({ steps: 60, tokens: 1, minutes: 1 }))).toMatch(/at most 50 steps per task \(OUTPOST_TASK_MAX_STEPS\)/);
    expect(await refusal(check({ steps: 1, tokens: 1, minutes: 0 }))).toMatch(/whole number above 0 for minutes/);
    expect(await refusal(check({ steps: 1.5, tokens: 1, minutes: 1 }))).toMatch(/whole number/);
    expect(svc.taskLimits).toEqual({ defaults: { steps: 25, tokens: 400_000, minutes: 20 }, caps: { steps: 50, tokens: 1_000_000, minutes: 30 } });
    expect(svc.limitsFor({ taskLimits: null } as Workspace)).toEqual({ steps: 25, tokens: 400_000, minutes: 20 });
  });

  it("allows commands only with a sandbox, and sites only from the server's own list", async () => {
    const off = (await setup()).svc;
    expect(await refusal(off.check({ writeExtensions: null, mcpServers: [], commands: true }))).toMatch(/Commands can't be turned on: commands are turned off/);
    const { root, svc } = await setup({ commandSandbox: "none" });
    const ok = await svc.check({ writeExtensions: null, mcpServers: [], commands: true, commandHosts: ["https://PyPI.org/simple/", "files.pythonhosted.org"] });
    expect(ok).toMatchObject({ commands: true, commandHosts: ["pypi.org", "files.pythonhosted.org"] });
    expect(await refusal(svc.check({ writeExtensions: null, mcpServers: [], commands: true, commandHosts: ["evil.example"] }))).toMatch(/does not let commands reach evil.example/);
    expect(await refusal(svc.check({ writeExtensions: null, mcpServers: [], commands: true, commandHosts: [".org"] }))).toMatch(/Not a site name|does not let/);
    expect(await refusal(svc.check({ writeExtensions: null, mcpServers: [], commands: true, commandHosts: [".pythonhosted.org.evil"] }))).toMatch(/does not let/);
    expect(await refusal(svc.check({ writeExtensions: null, mcpServers: [], commands: true, commandHosts: ["10.0.0.1:22"] }))).toMatch(/Not a site name|does not let/);

    // The tools come only where commands are on and the workspace may change things.
    svc.setDefinitions([
      def({ id: 1, path: path.join(root, "a"), commands: true, commandHosts: ["pypi.org"] }),
      def({ id: 2, path: path.join(root, "a", "b"), commands: true, mode: "read" }),
    ]);
    const names = async (id: number) => {
      const rt = await svc.acquire(id);
      svc.release(rt);
      return rt.tools.map((t) => t.name);
    };
    expect(await names(1)).toEqual(expect.arrayContaining(["run_command", "check_environment"]));
    expect(await names(2)).not.toContain("run_command");
    expect(svc.commands).toMatchObject({ sandbox: "none", hosts: ["pypi.org", ".pythonhosted.org"] });
  });

  it("works only in workspaces the gateway sent, and checks each again", async () => {
    const { base, root, svc } = await setup();
    expect(await refusal(svc.acquire(1))).toMatch(/No such workspace/);
    svc.setDefinitions([def({ id: 1, path: path.join(root, "a"), mode: "read" }), def({ id: 2, path: path.join(base, "outside") })]);

    const rt = await svc.acquire(1);
    expect(rt.tools.length).toBeGreaterThan(0);
    expect(rt.tools.some((t) => t.writes)).toBe(false);
    expect(rt.guard.root).toBe(path.join(root, "a"));
    svc.release(rt);

    // A folder the gateway stored but outside this agent's roots: refused here.
    expect(await refusal(svc.acquire(2))).toMatch(/outside what this server lets Outpost reach/);
    expect(await svc.problems()).toMatchObject({ 1: null, 2: expect.stringMatching(/outside what/) });

    // A changed definition applies to the next instruction.
    svc.setDefinitions([def({ id: 1, path: path.join(root, "a"), mode: "write" })]);
    const rt2 = await svc.acquire(1);
    expect(rt2.tools.some((t) => t.writes)).toBe(true);
    svc.release(rt2);

    svc.setDefinitions([def({ id: 1, path: path.join(root, "a"), archived: true })]);
    expect(await refusal(svc.acquire(1))).toMatch(/archived/);
    expect(await refusal(svc.acquire(2))).toMatch(/No such workspace/);
  });

  it("suggests folders in the roots that are not workspaces yet, never protected ones", async () => {
    const { root, svc } = await setup();
    svc.setDefinitions([def({ id: 1, path: path.join(root, "a") })]);
    const s = await svc.suggestions();
    expect(s).toContain(root);
    expect(s).not.toContain(path.join(root, "a"));
    expect(s).not.toContain(path.join(root, ".git"));
  });
});

describe("file browser reads", () => {
  it("lists without protected names or links out, and redacts secrets in text", async () => {
    const base = tmp();
    const root = path.join(base, "w");
    fs.mkdirSync(path.join(root, "docs"), { recursive: true });
    fs.mkdirSync(path.join(base, "outside"));
    fs.writeFileSync(path.join(root, ".env"), "KEY=1");
    fs.writeFileSync(path.join(root, "notes.md"), "token: air_live_abcdefghijklmnopqrstuvwxyz123456\nhello");
    fs.writeFileSync(path.join(root, "bin.dat"), Buffer.from([1, 0, 2]));
    fs.symlinkSync(path.join(base, "outside"), path.join(root, "out"), "junction");
    const guard = await PathGuard.create(root);

    const list = await listFiles(guard, "");
    expect(list.entries.map((e) => e.name)).toEqual(["docs", "bin.dat", "notes.md"]);
    expect(list.hidden).toBe(2);
    expect(await readFile(guard, "bin.dat")).toMatchObject({ kind: "binary" });
    const notes = await readFile(guard, "notes.md");
    expect(notes).toMatchObject({ kind: "text", path: "notes.md" });
    expect(await readFile(guard, ".env").catch((e) => e.status)).toBe(403);
    expect(await listFiles(guard, "../").catch((e) => e.status)).toBe(403);
    expect(await readFile(guard, "missing.md").catch((e) => e.status)).toBe(404);
  });
});

describe("permission mode on the agent", () => {
  it("ends an expired Auto and never goes above the workspace's limit", () => {
    const soon = new Date(Date.now() + 60_000).toISOString();
    const past = new Date(Date.now() - 1_000).toISOString();
    expect(effectiveMode({ mode: "auto", autoUntil: soon, autoReturn: "ask", max: "auto" })).toBe("auto");
    expect(effectiveMode({ mode: "auto", autoUntil: past, autoReturn: "ask", max: "auto" })).toBe("ask");
    expect(effectiveMode({ mode: "auto", autoUntil: null, autoReturn: null, max: "auto" })).toBe("risky");
    expect(effectiveMode({ mode: "auto", autoUntil: soon, autoReturn: "ask", max: "risky" })).toBe("risky");
    expect(effectiveMode({ mode: "risky", autoUntil: null, autoReturn: null, max: "ask" })).toBe("ask");
    expect(effectiveMode({ mode: "plan", autoUntil: null, autoReturn: null, max: "ask" })).toBe("plan");
  });
});

describe("agent config", () => {
  const base = { AI_GATEWAY_KEY: "air_x", OUTPOST_ALLOWED_ROOT: path.join(os.tmpdir(), "sandbox") };
  it("takes the scope from OUTPOST_SCOPE (or the older roots, or the allowed folder), and keeps its own files in the hard floor", () => {
    const roots = [path.join(os.tmpdir(), "r1"), path.join(os.tmpdir(), "r2")];
    expect(loadConfig(base).workspaceRoots).toEqual([path.join(os.tmpdir(), "sandbox")]);
    const cfg = loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(",") });
    expect(cfg.workspaceRoots).toEqual(roots);
    expect(cfg.firstWorkspace).toBe(path.join(os.tmpdir(), "sandbox"));
    expect(loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(","), OUTPOST_SCOPE: roots[1] }).workspaceRoots).toEqual([roots[1]]);
    // Its database, snapshots, keys and audit log are in the floor, wherever they are.
    const placed = loadConfig({ ...base, OUTPOST_AGENT_DB: path.join(roots[1]!, "x.db"), OUTPOST_SNAPSHOTS_DIR: path.join(roots[0]!, "snaps"), OUTPOST_FLOOR: path.join(roots[0]!, "extra") });
    for (const p of [path.join(roots[1]!, "x.db"), path.join(roots[0]!, "snaps"), path.join(roots[0]!, "extra")]) expect(placed.floor).toContain(p);
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: "relative/path" })).toThrow(/absolute/);
    expect(() => loadConfig({ ...base, OUTPOST_SECRETS_ALLOW: "relative/.env" })).toThrow(/absolute/);
    const { OUTPOST_ALLOWED_ROOT: _r, ...noRoot } = base;
    // With nothing set: the whole system on a server; on Windows (development) the scope must be given.
    if (process.platform === "win32") expect(() => loadConfig(noRoot)).toThrow(/OUTPOST_SCOPE/);
    else expect(loadConfig(noRoot).workspaceRoots).toEqual(["/"]);
    expect(loadConfig({ ...noRoot, OUTPOST_WORKSPACE_ROOTS: roots[0] }).firstWorkspace).toBeNull();
    // No AI key on servers: the Outpost gateway holds it. One left in a server's settings is only flagged.
    const bare = loadConfig({ OUTPOST_ALLOWED_ROOT: base.OUTPOST_ALLOWED_ROOT });
    expect(bare).not.toHaveProperty("apiKey");
    expect(bare.staleAiKey).toBe(false);
    expect(loadConfig({ ...base, OUTPOST_ENV_FILE: path.join(os.tmpdir(), "no-such-agent.env") }).staleAiKey).toBe(true);
  });
  it("takes the gateway's address from enrolment unless overridden, and only over wss://", () => {
    expect(loadConfig(base).gatewayLink).toBeNull();
    expect(loadConfig({ ...base, OUTPOST_GATEWAY_LINK: "wss://gw.example/agent" }).gatewayLink).toBe("wss://gw.example/agent");
    expect(() => loadConfig({ ...base, OUTPOST_GATEWAY_LINK: "ws://gw.example/agent" })).toThrow(/wss/);
    expect(loadConfig({ ...base, OUTPOST_AGENT_IDENTITY_DIR: path.join(os.tmpdir(), "sandbox", "id") }).floor).toContain(path.join(os.tmpdir(), "sandbox", "id"));
  });
});

describe("agent identity", () => {
  it("saves key and certificate together, readable only by this user, and refuses a mismatched pair", async () => {
    const { generateKeyPairSync } = await import("node:crypto");
    const { issue } = await import("../../gateway/src/link/x509.js");
    const ca = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const issuer = { name: "Outpost private CA", key: ca.privateKey, publicKey: ca.publicKey };
    const now = Date.now();
    const caPem = issue({ subject: issuer.name, publicKey: ca.publicKey, notBefore: new Date(now - 60_000), notAfter: new Date(now + 86_400_000), issuer, kind: "ca" }).pem;
    const mine = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const cert = issue({ subject: "a1", publicKey: mine.publicKey, notBefore: new Date(now - 60_000), notAfter: new Date(now + 3_600_000), issuer, kind: "client" }).pem;
    const dir = tmp();
    const id = { agentId: "a1", name: "n", url: "wss://localhost:3001/agent", key: mine.privateKey.export({ type: "pkcs8", format: "pem" }) as string, cert, ca: caPem };
    saveIdentity(dir, id);
    expect(loadIdentity(dir)).toEqual(id);
    if (process.platform !== "win32") expect(fs.statSync(path.join(dir, "identity.json")).mode & 0o077).toBe(0);
    expect(Math.abs(certExpiry(id).getTime() - (now + 3_600_000))).toBeLessThan(2_000);

    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    expect(() => saveIdentity(dir, { ...id, key: other.privateKey.export({ type: "pkcs8", format: "pem" }) as string })).toThrow(/not for this key/);
    expect(loadIdentity(tmp())).toBeNull();
    fs.writeFileSync(path.join(dir, "identity.json"), "{");
    expect(() => loadIdentity(dir)).toThrow(/damaged/);
  });

  it("refuses a code that isn't one, before contacting anything", async () => {
    await expect(enrol("hello")).rejects.toThrow(/not an Outpost enrolment code/);
  });
});

describe("the AI through the Outpost gateway", () => {
  const body = { model: "small" as const, input: "hi" };
  const answer = { id: "r", model: "small", output_text: "{}", output_json: {} };

  it("sends ai_call for the task, resolves on ai_result, tells the gateway when stopped", async () => {
    const relay = new AiRelayService();
    const sent: any[] = [];
    relay.attach((m) => (sent.push(m), true));
    const retries: number[] = [];
    const ai = relay.forTask("t1", (n) => retries.push(n));
    const p = ai.respond(body);
    expect(sent[0]).toMatchObject({ type: "ai_call", taskId: "t1", body });
    relay.handle({ type: "ai_retry", id: sent[0].id, attempt: 1, waitMs: 2000, code: "too_many_processes" });
    relay.handle({ type: "ai_result", id: sent[0].id, ok: true, response: answer });
    await expect(p).resolves.toEqual(answer);
    expect(retries).toEqual([1]);

    const refused = ai.respond(body);
    relay.handle({ type: "ai_result", id: sent[1].id, ok: false, error: { status: 401, code: "unauthorized", message: "bad key" } });
    await expect(refused).rejects.toMatchObject({ name: "GatewayError", status: 401, code: "unauthorized", detail: "bad key" });

    const stop = new AbortController();
    const stopped = ai.respond(body, stop.signal);
    stop.abort(new Error("stopped"));
    await expect(stopped).rejects.toThrow("stopped");
    expect(sent.at(-1)).toEqual({ type: "ai_cancel", id: sent[2].id });
    expect(relay.count).toBe(0);
  });

  it("fails at once without a session, and every waiting call when the session ends", async () => {
    const relay = new AiRelayService();
    relay.attach(() => false);
    await expect(relay.forTask("t1").respond(body)).rejects.toMatchObject({ code: "link_lost" });
    relay.attach(() => true);
    const waiting = [relay.forTask("t1").respond(body), relay.forTask("t2").respond(body)];
    relay.failAll();
    for (const w of waiting) await expect(w).rejects.toMatchObject({ code: "link_lost" });
  });
});

