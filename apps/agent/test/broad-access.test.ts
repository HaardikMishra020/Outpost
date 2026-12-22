/**
 * Step 8, broad access: the rules (and who may loosen them), system folders in
 * undo snapshots, and the shell tool running a checked line for real.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PathGuard, RuleSet, type AccessScope } from "@outpost/agent";
import { describe, expect, it } from "vitest";
import { AuditService } from "../src/audit.service.js";
import { findShell, shellTool } from "../src/commands/shell-tool.js";
import { loadConfig, type AgentConfig } from "../src/config.js";
import { Database } from "../src/db/database.js";
import { AgentStore } from "../src/db/store.js";
import { PasskeysService } from "../src/passkeys.service.js";
import { RuleError, RulesService } from "../src/rules.service.js";
import { SnapshotsService } from "../src/snapshots.service.js";
import { FakePasskey } from "./fake-passkey.js";

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-broad-")));

describe("rules on the agent", () => {
  const make = (signed = true) => {
    const dir = tmp();
    const cfg = {
      ...loadConfig({ AI_GATEWAY_KEY: "air_x", OUTPOST_ALLOWED_ROOT: path.join(dir, "sandbox"), OUTPOST_AGENT_DB: ":memory:" }),
      auditLog: path.join(dir, "audit.jsonl"),
      signedApprovals: signed,
    } as AgentConfig;
    const store = new AgentStore(new Database(":memory:"));
    const audit = new AuditService(cfg as any);
    const passkeys = new PasskeysService(cfg, store, audit);
    return { store, passkeys, rules: new RulesService(store, passkeys, audit), audit: () => fs.readFileSync(cfg.auditLog, "utf8") };
  };
  const refused = (fn: () => unknown, status: number, re: RegExp) => {
    let err: unknown;
    try {
      fn();
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(RuleError);
    expect((err as RuleError).status).toBe(status);
    expect((err as RuleError).message).toMatch(re);
  };

  it("ships the package mirrors as allowed hosts", () => {
    const { rules } = make();
    expect(rules.set.hostAllowed("deb.debian.org")).toBe(true);
    expect(rules.set.hostAllowed("eu-west-1.ec2.archive.ubuntu.com")).toBe(true);
    expect(rules.set.hostAllowed("evil.example.com")).toBe(false);
  });

  it("tightening needs no signature; loosening needs the person's passkey, for exactly that change", () => {
    const { store, passkeys, rules, audit } = make();
    const pk = new FakePasskey();
    passkeys.add({ user: "ana", ...pk.registration("ana", "Laptop", store.passkeys.createCode("ana", 15)) });
    let changed = 0;
    rules.onChange(() => changed++);

    // A deny rule: straight in.
    const deny = { effect: "deny" as const, kind: "command" as const, pattern: "docker system prune *" };
    expect(rules.challenge("ana", { op: "add", rule: deny })).toEqual({ required: false });
    rules.apply("ana", { op: "add", rule: deny });
    expect(rules.set.decide({ commands: [["docker", "system", "prune", "-a"]] })?.effect).toBe("deny");
    expect(changed).toBe(1);

    // An allow rule: only signed.
    const allow = { effect: "allow" as const, kind: "command" as const, pattern: "systemctl restart nginx" };
    refused(() => rules.apply("ana", { op: "add", rule: allow }), 403, /needs your passkey/);
    const c = rules.challenge("ana", { op: "add", rule: allow });
    expect(c.required).toBe(true);
    if (!c.required) return;
    // The signature can't be moved to another change.
    const other = { ...allow, pattern: "rm *" };
    refused(() => rules.apply("ana", { op: "add", rule: other }, { challenge: c.challenge, assertion: pk.sign(c.challenge) }), 403, /does not match/);
    rules.apply("ana", { op: "add", rule: allow }, { challenge: c.challenge, assertion: pk.sign(c.challenge) });
    expect(rules.list().find((r) => r.pattern === "systemctl restart nginx")).toMatchObject({ signed: true, createdBy: "ana" });
    refused(() => rules.apply("ana", { op: "add", rule: allow }), 409, /already there/);

    // Removing the deny rule loosens: signed. Removing an allow rule tightens: not.
    const denyId = rules.list().find((r) => r.effect === "deny")!.id;
    refused(() => rules.apply("ana", { op: "remove", id: denyId }), 403, /passkey/);
    const allowId = rules.list().find((r) => r.pattern === "systemctl restart nginx")!.id;
    rules.apply("ana", { op: "remove", id: allowId });
    expect(audit()).toMatch(/rule_added[\s\S]*rule_removed/);
  });

  it("checks what admins enter, and works without signing when signing is off", () => {
    const { rules } = make(false);
    refused(() => rules.apply("ana", { op: "add", rule: { effect: "allow", kind: "write", pattern: "/**" } }), 400, /every path/);
    refused(() => rules.apply("ana", { op: "remove", id: "nope" }), 404, /No such rule/);
    rules.apply("ana", { op: "add", rule: { effect: "allow", kind: "write", pattern: "/etc/nginx/**" } });
    expect(rules.set.decide({ writes: ["/etc/nginx/sites-enabled/app"] })?.effect).toBe("allow");
  });
});

describe("system folders in undo snapshots", () => {
  const git = (() => {
    try {
      execFileSync("git", ["--version"]);
      return true;
    } catch {
      return false;
    }
  })();

  it.skipIf(!git)("records a change in a folder like /etc, leaves its secrets and Outpost's settings out, and undoes it", async () => {
    const base = tmp();
    const etc = path.join(base, "etc");
    fs.mkdirSync(path.join(etc, "nginx"), { recursive: true });
    fs.mkdirSync(path.join(etc, "outpost"));
    fs.writeFileSync(path.join(etc, "nginx", "nginx.conf"), "worker_processes 1;\n");
    fs.writeFileSync(path.join(etc, "shadow"), "root:$6$hash\n");
    fs.writeFileSync(path.join(etc, "outpost", "outpost.env"), "AI_GATEWAY_KEY=air_secret\n");
    const svc = new SnapshotsService({ snapshotsDir: path.join(base, "snaps"), floor: [path.join(etc, "outpost")] });
    await svc.onModuleInit();
    expect(await svc.areaStatus(etc)).toEqual({ available: true });

    const { recorded } = await svc.aroundArea(etc, "shell", async () => {
      fs.writeFileSync(path.join(etc, "nginx", "nginx.conf"), "worker_processes 4;\n");
      fs.writeFileSync(path.join(etc, "nginx", "app.conf"), "server {}\n");
      fs.writeFileSync(path.join(etc, "shadow"), "root:$6$changed\n");
      fs.writeFileSync(path.join(etc, "outpost", "outpost.env"), "AI_GATEWAY_KEY=air_other\n");
    });
    expect(recorded?.files.map((f) => f.path).sort()).toEqual(["nginx/app.conf", "nginx/nginx.conf"]);
    // Nothing secret was copied into the snapshot store.
    const store = execFileSync("git", [`--git-dir=${path.join(base, "snaps", `system-${etc.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "")}.git`)}`, "log", "--all", "-p"], { encoding: "utf8" });
    expect(store).not.toMatch(/air_|\$6\$/);

    const guard = await PathGuard.create(etc, { roots: [etc], floor: [path.join(etc, "outpost")], secretsAllowed: [] });
    await svc.undoArea({ ...recorded!, id: "c1", conversationId: "x", workspaceId: 1, tool: "shell", at: "", undoneAt: null, area: etc } as any, guard);
    expect(fs.readFileSync(path.join(etc, "nginx", "nginx.conf"), "utf8")).toBe("worker_processes 1;\n");
    expect(fs.existsSync(path.join(etc, "nginx", "app.conf"))).toBe(false);
    expect(fs.readFileSync(path.join(etc, "shadow"), "utf8")).toBe("root:$6$changed\n");
  });
});

describe("the shell tool", async () => {
  const shell = await findShell("auto");

  it.skipIf(!shell.path)("runs a checked line in the working folder, refuses the floor, and asks for what it can't check", async () => {
    const base = tmp();
    const work = path.join(base, "work");
    fs.mkdirSync(work);
    fs.mkdirSync(path.join(base, "outpost"));
    const scope: AccessScope = { roots: [base], floor: [path.join(base, "outpost")], secretsAllowed: [] };
    const guard = await PathGuard.create(work, scope, null);
    const tool = shellTool({ shell: shell.path!, guard, scope, rules: () => new RuleSet([]), home: base, maxSeconds: 30, user: "test" });

    const p = await tool.preview!({ command: "echo hello > a.txt && cat a.txt | tr a-z A-Z", cwd: "." });
    expect(p).toMatchObject({ ok: true, risk: "normal", action: "Run on the server" });
    const r = await tool.run({ command: "echo hello > a.txt && cat a.txt | tr a-z A-Z", cwd: "." });
    expect(r.ok).toBe(true);
    expect(r.text).toMatch(/HELLO/);
    expect(r.command?.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(work, "a.txt"), "utf8").trim()).toBe("hello");

    // Outpost's own files: refused before anything runs.
    const floor = `cat ${path.join(base, "outpost", "x").split(path.sep).join("/")}`;
    expect(await tool.preview!({ command: floor, cwd: "." })).toMatchObject({ ok: false, reason: expect.stringMatching(/Outpost's own/) });
    expect((await tool.run({ command: floor, cwd: "." })).text).toMatch(/^Refused/);
    // What it can't check part by part always asks.
    expect(await tool.preview!({ command: "echo $(whoami)", cwd: "." })).toMatchObject({ ok: true, risk: "critical", warning: expect.stringMatching(/Always asks/) });
    // The AI key never reaches a command.
    process.env.AI_GATEWAY_KEY = "air_must_not_leak_123456";
    try {
      const env = await tool.run({ command: "env", cwd: "." });
      expect(env.text).not.toContain("air_must_not_leak");
    } finally {
      delete process.env.AI_GATEWAY_KEY;
    }
  });
});
