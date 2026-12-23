/**
 * Installs the agent on THIS machine for real, with the command the admin page gives, and
 * checks that it connects, runs a command, comes back after being killed, survives an update,
 * is set to start with the machine, and leaves nothing behind when removed.
 *
 *   pnpm -r build && ./deploy/build-agent-bundles.sh && node scripts/check-agent-install.mjs --this-machine
 *
 * With --keep it stops after the install and leaves the agent, to restart the machine and look.
 *
 * For throwaway machines (CI, a container with systemd): it needs administrator rights and ends
 * by deleting the agent and its data. It refuses to run where an agent is already installed.
 * The gateway and a stand-in for the AI run here too, so it needs no key.
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const gatewayDir = path.join(root, "apps", "gateway");
const { WebSocket } = createRequire(path.join(gatewayDir, "package.json"))("ws");
const { hashPassword } = await import(pathToFileURL(path.join(gatewayDir, "dist", "auth", "password.js")).href);

const win = process.platform === "win32";
const mac = process.platform === "darwin";
const app = win ? "C:\\Program Files\\Outpost\\agent" : "/opt/outpost/agent";
const data = win ? "C:\\ProgramData\\Outpost" : "/var/lib/outpost/agent";
const refuse = (why) => {
  console.error(`FAILED: ${why}`);
  process.exit(1);
};
if (!process.argv.includes("--this-machine")) refuse("this installs and then deletes the agent on this machine; add --this-machine if that is what you want");
if (fs.existsSync(app) || fs.existsSync(data)) refuse("an Outpost agent is already installed here; not touching it");

const PORT = 3917;
const AI_PORT = 3918;
const origin = `http://localhost:${PORT}`;
const PASSWORD = "password for the install check";
const base = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-install-check-"));
let gatewayLog = "";
let gateway;

let lastOutput = "";
// Written at once: on Windows, console.log's last lines are lost when the process exits.
const print = (text) => fs.writeSync(1, `${text}\n`);
const passed = [];
function fail(message) {
  const log = win ? `${data}\\logs\\agent.log` : "/var/log/outpost/agent/agent.log";
  const agentLog = win
    ? fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "(no agent log)"
    : output("sudo", ["sh", "-c", mac ? `tail -n 60 ${log}` : "journalctl -u outpost-agent -n 60 --no-pager"]);
  // On GitHub, also as an annotation: readable without opening the log.
  const short = `${message}\n--- passed: ${passed.join("; ")}\n--- last command\n${lastOutput.slice(-1300)}\n--- agent\n${agentLog.slice(-1300)}`;
  if (process.env.GITHUB_ACTIONS) print(`\n::error::${short.replace(/\x1b\[\d+m/g, "").replace(/%/g, "%25").replace(/\r/g, "").replace(/\n/g, "%0A")}`);
  print(`\nFAILED: ${message}\n--- gateway ---\n${gatewayLog.slice(-3000)}\n--- agent ---\n${agentLog.slice(-4000)}`);
  gateway?.kill();
  process.exit(1);
}
for (const e of ["unhandledRejection", "uncaughtException"]) process.on(e, (err) => fail(err?.stack ?? String(err)));

const ok = (what) => {
  passed.push(what);
  print(`OK    ${what}`);
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what, seconds) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) fail(`timed out after ${seconds} s waiting for ${what}`);
    await wait(500);
  }
}
// A window someone opens doesn't have PowerShell 7's module path, which GitHub's steps do.
const windowEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== "psmodulepath"));
/** Run a line as a person would paste it. */
function paste(line) {
  const r = win
    ? spawnSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", line], { encoding: "utf8", env: windowEnv })
    : spawnSync("bash", ["-c", line], { encoding: "utf8" });
  lastOutput = `${r.stdout ?? ""}${r.stderr ?? ""}${r.error ?? ""}`;
  print(lastOutput);
  return r.status;
}
const output = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", env: windowEnv });
  return `${r.stdout ?? ""}${r.stderr ?? ""}`;
};

// ---------- a stand-in for the AI: one shell command, then done ----------
const LINE = win ? "Set-Content hello.txt 'made by the agent'; Get-Content hello.txt; whoami" : "echo 'made by the agent' > hello.txt; cat hello.txt; whoami";
http
  .createServer((req, res) => {
    const json = (body) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (req.url === "/health") return json({ ok: true, app_enabled: true, models: ["small"], account: { usable: true } });
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const last = JSON.parse(body).input.at(-1).content;
      const reply = last.startsWith("TOOL RESULT")
        ? { action: "finish", tool: "", arguments: "{}", message: last }
        : { action: "call_tool", tool: "shell", arguments: JSON.stringify({ command: LINE }), message: "Running it." };
      json({ id: "x", model: "small", output_text: JSON.stringify(reply), output_json: reply, usage: { input_tokens: 1, output_tokens: 1, cached_tokens: 0 } });
    });
  })
  .listen(AI_PORT, "127.0.0.1");

// ---------- the gateway ----------
gateway = spawn(process.execPath, ["dist/main.js"], {
  cwd: gatewayDir,
  stdio: ["ignore", "pipe", "pipe"],
  env: {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    OUTPOST_AUDIT_LOG: path.join(base, "logs", "audit.jsonl"),
    OUTPOST_DB: path.join(base, "data", "outpost.db"),
    OUTPOST_AGENT_ENROL_FILE: path.join(base, "data", "agent-enrol"),
    OUTPOST_USERNAME: "tester",
    OUTPOST_PASSWORD_HASH: await hashPassword(PASSWORD),
    OUTPOST_PORT: String(PORT),
    OUTPOST_PUBLIC_ORIGINS: origin,
    OUTPOST_AGENT_LINK: "sealed",
    OUTPOST_AGENT_PUBLIC_URL: `ws://localhost:${PORT}/agent`,
    OUTPOST_WEB_DIR: path.join(base, "no-web"),
    OUTPOST_BUNDLE_DIR: path.join(root, "dist-bundles"),
    AI_GATEWAY_URL: `http://127.0.0.1:${AI_PORT}`,
    AI_GATEWAY_KEY: "air_test",
  },
});
for (const s of [gateway.stdout, gateway.stderr]) s.on("data", (d) => (gatewayLog += d));
await until(() => fetch(`${origin}/api/me`).then(() => true, () => false), "the gateway", 30);

const login = await fetch(`${origin}/api/login`, { method: "POST", headers: { "content-type": "application/json", origin }, body: JSON.stringify({ username: "tester", password: PASSWORD }) });
const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0];
const api = async (method, url, body) => {
  const res = await fetch(`${origin}${url}`, { method, headers: { cookie, origin, ...(body ? { "content-type": "application/json" } : {}) }, body: body && JSON.stringify(body) });
  if (!res.ok) fail(`${method} ${url}: ${res.status} ${await res.text()}`);
  return res.json();
};
// A kept-alive connection may have gone stale while an install ran: then just ask again.
const connected = () => api("GET", "/api/admin/agents").then((r) => r.items.find((a) => a.connected), () => null);

// ---------- install ----------
const made = await api("POST", "/api/admin/agents", { name: "Install check", confirmPassword: PASSWORD });
const command = win ? made.commandWindows : made.command;
if (!command) fail("the gateway offers no install command for this system (no bundle?)");
if (paste(command) !== 0) fail("the install command failed");
const agent = await until(connected, "the agent to connect", 60);
ok(`installed and connected: agent ${agent.version}`);
if (process.argv.includes("--keep")) {
  gateway.kill();
  process.exit(0);
}

// ---------- a real command through it ----------
const spaces = await api("GET", "/api/admin/workspaces");
const space = (spaces.items ?? spaces)[0];
if (!space) fail("the agent offered no first working folder");
await api("PATCH", `/api/admin/workspaces/${space.id}`, { confirmPassword: PASSWORD, commands: true });
const ws = new WebSocket(`${origin.replace("http", "ws")}/ws`, { headers: { origin, cookie } });
const seen = [];
ws.on("message", (d) => {
  const m = JSON.parse(d.toString());
  seen.push(m);
  if (m.type === "approval_request") ws.send(JSON.stringify({ type: "approval", id: m.id, approved: true }));
});
await until(() => seen.some((m) => m.type === "hello"), "the chat to open", 20);
ws.send(JSON.stringify({ type: "instruction", text: "Say hello", mode: "risky" }));
const reply = await until(() => seen.find((m) => m.type === "reply"), "the reply", 120);
if (!/Exit code: 0/.test(reply.text) || !/made by the agent/.test(reply.text) || !(win ? /nt authority\\system/i : /root/).test(reply.text)) fail(`the command did not run as it should:\n${reply.text}`);
ok(`ran a command in ${space.path} as ${win ? "SYSTEM" : "root"}`);
const undo = seen.some((m) => JSON.stringify(m).includes("hello.txt") && m.type !== "reply" && /undo|change/i.test(m.type));
print(`      ${undo ? "the change was recorded for undo" : "note: no undo record seen for the change"}`);

// ---------- killed: it must come back by itself ----------
const pids = () =>
  (win
    ? output("powershell.exe", ["-NoProfile", "-Command", `Get-Process node -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '${app}\\*' } | ForEach-Object Id`])
    : output("sudo", ["pgrep", "-f", `^${app}/node/bin/node`])
  )
    .split(/\s+/)
    .filter((p) => /^\d+$/.test(p));
const before = pids();
if (!before.length) fail("the agent's process was not found");
for (const p of before) win ? output("taskkill.exe", ["/F", "/PID", p]) : output("sudo", ["kill", "-9", p]);
const killedAt = Date.now();
await until(() => pids().some((p) => !before.includes(p)), "the agent to start again after being killed", 150);
await until(connected, "the agent to connect again", 60);
ok(`killed, and back by itself after ${Math.round((Date.now() - killedAt) / 1000)} s`);

// ---------- set to start with the machine ----------
const boot = win
  ? output("powershell.exe", ["-NoProfile", "-Command", "$t = Get-ScheduledTask 'Outpost Agent'; $t.Triggers.CimClass.CimClassName; $t.Settings.Enabled; $t.Principal.UserId; $t.Settings.ExecutionTimeLimit"])
  : mac
    ? output("sudo", ["plutil", "-p", "/Library/LaunchDaemons/online.outpost.agent.plist"])
    : output("systemctl", ["is-enabled", "outpost-agent"]);
if (!(win ? /MSFT_TaskBootTrigger[\s\S]*True[\s\S]*SYSTEM[\s\S]*PT0S/ : mac ? /"RunAtLoad" => (1|true)/ : /^enabled/).test(boot)) fail(`it is not set to start with the machine:\n${boot}`);
ok("set to start with the machine");

// ---------- only administrators can read its key ----------
if (win) {
  const acl = output("icacls.exe", [data]) + output("icacls.exe", [`${data}\\identity\\identity.json`]);
  if (/Users|Everyone|Authenticated/i.test(acl.replace(/C:\\Users\S*/g, ""))) fail(`others can read the agent's data:\n${acl}`);
} else if (!/^7?700|^600/.test(output("sudo", ["stat", ...(mac ? ["-f", "%Lp"] : ["-c", "%a"]), data]).trim())) fail("others can read the agent's data");
ok("its key and records are for administrators only");

// ---------- update, then remove ----------
if (paste(command) !== 0) fail("running the command again (an update) failed");
await until(connected, "the agent to connect after the update", 60);
ok("updated in place, still enrolled");
const remove = command.replace(win ? /-Code \S+$/ : /--code \S+$/, win ? "-Uninstall -Purge" : "--uninstall --purge");
if (paste(remove) !== 0) fail("the uninstall failed");
if (fs.existsSync(app) || fs.existsSync(data) || pids().length) fail("something was left behind");
ok("removed, nothing left behind");

ws.close();
gateway.kill();
await wait(500);
fs.rmSync(base, { recursive: true, force: true });
print("\nEverything passed.");
process.exit(0);
