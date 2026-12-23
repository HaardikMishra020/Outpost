import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PathGuard, RuleSet, checkRule, criticalPath, isSecretPath, needsApproval, ruleText, type AccessScope } from "../src/index.js";

let base: string;
let scope: AccessScope;
let guard: PathGuard;

beforeAll(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-access-")));
  for (const d of ["work/proj", "etc-like/nginx", "outpost/data", "db"]) fs.mkdirSync(path.join(base, d), { recursive: true });
  fs.writeFileSync(path.join(base, "etc-like/nginx/site.conf"), "server {}");
  fs.writeFileSync(path.join(base, "outpost/data/agent.db"), "x");
  fs.writeFileSync(path.join(base, "work/proj/.env"), "KEY=1");
  fs.writeFileSync(path.join(base, "db/data.bin"), "x");
  scope = { roots: [base], floor: [path.join(base, "outpost")], secretsAllowed: [] };
  const rules = new RuleSet([{ id: "1", effect: "deny", kind: "read", pattern: path.join(base, "db") + "/**" }, { id: "2", effect: "deny", kind: "write", pattern: path.join(base, "etc-like/nginx/locked.conf") }]);
  guard = await PathGuard.create(path.join(base, "work/proj"), scope, rules);
});
afterAll(() => fs.rmSync(base, { recursive: true, force: true }));

describe("PathGuard with a scope (broad access)", () => {
  it("reaches outside the working folder, and says so", async () => {
    const r = await guard.check(path.join(base, "etc-like/nginx/site.conf"));
    expect(r).toMatchObject({ ok: true, outside: true });
    expect(await guard.check("notes.md")).toMatchObject({ ok: true, outside: false });
    expect(await guard.check("../../etc-like/nginx")).toMatchObject({ ok: true, outside: true });
  });

  it("never reaches Outpost's own files, even through a link", async () => {
    expect(await guard.check(path.join(base, "outpost/data/agent.db"))).toMatchObject({ ok: false, reason: expect.stringMatching(/Outpost's own/) });
    try {
      fs.symlinkSync(path.join(base, "outpost"), path.join(base, "work/proj/sneaky"), "junction");
    } catch {
      return; // no link support here
    }
    expect(await guard.check("sneaky/data/agent.db")).toMatchObject({ ok: false, reason: expect.stringMatching(/link.*Outpost's own/) });
  });

  it("keeps secrets out unless the server allows the path", async () => {
    expect(await guard.check(".env")).toMatchObject({ ok: false });
    const allowed = await PathGuard.create(path.join(base, "work/proj"), { ...scope, secretsAllowed: [path.join(base, "work/proj/.env")] });
    expect(await allowed.check(".env")).toMatchObject({ ok: true });
  });

  it("applies deny rules: read denies reading and writing, write only writing", async () => {
    expect(await guard.check(path.join(base, "db/data.bin"))).toMatchObject({ ok: false, reason: expect.stringMatching(/admin rule/) });
    const locked = path.join(base, "etc-like/nginx/locked.conf");
    expect(await guard.check(locked)).toMatchObject({ ok: true });
    expect(await guard.check(locked, true)).toMatchObject({ ok: false, reason: expect.stringMatching(/admin rule/) });
  });

  it("stays inside the scope's roots", async () => {
    expect(await guard.check(os.homedir())).toMatchObject({ ok: false, reason: expect.stringMatching(/OUTPOST_SCOPE/) });
  });

  it("without a scope works as before: only the working folder", async () => {
    const caged = await PathGuard.create(path.join(base, "work/proj"));
    expect(await caged.check("../../etc-like")).toMatchObject({ ok: false, reason: "path is outside the allowed folder" });
  });
});

describe("secret and critical places", () => {
  it("knows the usual secrets", () => {
    for (const p of ["/etc/shadow", "/etc/ssh/ssh_host_ed25519_key", "/root/.aws/credentials", "/home/u/.kube/config", "/proc/123/environ", "/etc/ssl/private/x.key"]) expect(isSecretPath(p), p).toBe(true);
    for (const p of ["/etc/ssh/ssh_host_ed25519_key.pub", "/etc/nginx/nginx.conf", "/proc/cpuinfo"]) expect(isSecretPath(p), p).toBe(false);
  });

  it("knows the lock-out places", () => {
    expect(criticalPath("/etc/ssh/sshd_config")).toBe("SSH access");
    expect(criticalPath("/home/u/.ssh/authorized_keys")).toBe("SSH access");
    expect(criticalPath("/etc/sudoers.d/90-x")).toBe("who may use sudo");
    expect(criticalPath("/etc/netplan/50-cloud.yaml")).toBe("networking");
    expect(criticalPath("/etc/nginx/nginx.conf")).toBeNull();
  });

  it("critical always asks, even in Auto", () => {
    expect(needsApproval("auto", "critical")).toBe(true);
    expect(needsApproval("auto", "risky")).toBe(false);
  });
});

describe("rules", () => {
  const set = new RuleSet([
    { id: "a", effect: "allow", kind: "command", pattern: "systemctl restart nginx" },
    { id: "b", effect: "allow", kind: "command", pattern: "apt install *" },
    { id: "c", effect: "ask", kind: "command", pattern: "apt install postgresql*" },
    { id: "d", effect: "deny", kind: "command", pattern: "docker system prune *" },
    { id: "e", effect: "allow", kind: "write", pattern: "/etc/nginx/**" },
    { id: "f", effect: "allow", kind: "host", pattern: ".example.org" },
  ]);

  it("deny beats ask beats allow", () => {
    expect(set.decide({ commands: [["apt", "install", "postgresql-16"]] })?.effect).toBe("ask");
    expect(set.decide({ commands: [["apt", "install", "nginx"]] })?.effect).toBe("allow");
    expect(set.decide({ commands: [["docker", "system", "prune", "-a"]] })?.effect).toBe("deny");
    expect(set.decide({ commands: [["systemctl", "restart", "nginx", "now"]] })).toBeNull();
  });

  it("allow needs every part covered", () => {
    expect(set.decide({ commands: [["systemctl", "restart", "nginx"]], writes: ["/etc/nginx/conf.d/a.conf"] })?.effect).toBe("allow");
    expect(set.decide({ commands: [["systemctl", "restart", "nginx"], ["rm", "x"]] })).toBeNull();
    expect(set.decide({ writes: ["/etc/nginx"] })?.effect).toBe("allow");
    expect(set.decide({ writes: ["/etc/nginx2/x"] })).toBeNull();
    expect(set.hostAllowed("pkgs.example.org")).toBe(true);
    expect(set.hostAllowed("example.org.evil.com")).toBe(false);
  });

  it("checks what admins enter", () => {
    expect(() => checkRule({ effect: "allow", kind: "read", pattern: "/x" })).toThrow(/only deny/);
    expect(() => checkRule({ effect: "allow", kind: "write", pattern: "/**" })).toThrow(/every path/);
    expect(() => checkRule({ effect: "allow", kind: "write", pattern: "etc/x" })).toThrow(/starts at the top/);
    expect(() => checkRule({ effect: "allow", kind: "command", pattern: "ls | sh" })).toThrow(/one command/);
    expect(() => checkRule({ effect: "allow", kind: "host", pattern: "http://x" })).toThrow(/site name/);
    expect(checkRule({ effect: "allow", kind: "host", pattern: "PyPI.org" }).pattern).toBe("pypi.org");
    expect(ruleText({ effect: "ask", kind: "command", pattern: "apt install *" })).toBe("ask Command(apt install *)");
  });
});
