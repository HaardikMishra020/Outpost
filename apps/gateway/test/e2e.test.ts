/**
 * Starts the real compiled gateway and agent (dist/) as two processes, linked
 * like on two machines, against a fake AI gateway on localhost, and drives
 * them like the browser does: login, WebSocket, saved conversations,
 * approvals, models, the admin API, and a gateway restart in the middle.
 * Run `pnpm build` first (the test script does).
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { hashPassword } from "../src/auth/password.js";
import { codeAt, stepOf } from "../src/auth/totp.js";
import { FakePasskey } from "../../agent/test/fake-passkey.js";

const serverDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PASSWORD = "test password for e2e";
const RAVI_PASSWORD = "ravi's own password";

let base: string;
let root: string;
let audit: string;
let gateway: http.Server;
let server: ChildProcess;
let agent: ChildProcess;
let agentAudit: string;
let agentLog = "";
let agentPort: number;
let proxy: Awaited<ReturnType<typeof startProxy>>;

/** A TCP relay to the gateway's agent port. cut() drops every connection through it, as a network blip would. */
function startProxy(target: number) {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((client) => {
    const upstream = net.connect(target, "127.0.0.1");
    for (const [s, other] of [
      [client, upstream],
      [upstream, client],
    ] as const) {
      sockets.add(s);
      // One side gone (or never reached): end the other too, as a real connection would.
      s.on("close", () => {
        sockets.delete(s);
        other.destroy();
      });
      s.on("error", () => undefined);
    }
    client.pipe(upstream).pipe(client);
  });
  return new Promise<{ port: number; cut(): void; close(): void }>((resolve) =>
    srv.listen(0, "127.0.0.1", () =>
      resolve({
        port: (srv.address() as net.AddressInfo).port,
        cut: () => {
          for (const s of sockets) s.destroy();
        },
        close: () => {
          for (const s of sockets) s.destroy();
          srv.close();
        },
      }),
    ),
  );
}

/** The tester's passkey, added in the first approval test; approving signs with it as a browser would. */
const passkey = new FakePasskey(-7);
let passkeyOrigin = "";
function approve(s: { send: (m: unknown) => Promise<unknown> }, approval: { id: string; signing?: { challenge: string } }) {
  if (!approval.signing) throw new Error("expected the approval to ask for a passkey");
  return s.send({ type: "approval", id: approval.id, approved: true, assertion: passkey.sign(approval.signing.challenge, { origin: passkeyOrigin }) });
}

/** Wait until fn() is true (checked every 100 ms, up to 10 s). */
async function until(fn: () => boolean, ms = 10_000) {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error(`timed out; agent log:\n${agentLog}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

/** Start (again) the agent process, keeping its output for error messages. */
function spawnAgent() {
  agentLog = "";
  agent = spawn(process.execPath, ["dist/main.js"], { cwd: agentDir, env: agentEnv, stdio: ["ignore", "pipe", "pipe"] });
  agent.stdout!.on("data", (d: Buffer) => (agentLog += d.toString()));
  agent.stderr!.on("data", (d: Buffer) => (agentLog += d.toString()));
}

async function killAgent() {
  const exited = new Promise((r) => agent.once("exit", r));
  agent.kill();
  await exited;
}

/** Run the agent's command line (enrol) and return its output and exit code. */
function agentCli(args: string[], env = agentEnv) {
  return new Promise<{ code: number | null; out: string }>((resolve) => {
    const p = spawn(process.execPath, ["dist/main.js", ...args], { cwd: agentDir, env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout!.on("data", (d: Buffer) => (out += d.toString()));
    p.stderr!.on("data", (d: Buffer) => (out += d.toString()));
    p.on("exit", (code) => resolve({ code, out }));
  });
}
let origin: string;
let serverEnv: NodeJS.ProcessEnv;
let agentEnv: NodeJS.ProcessEnv;
const agentDir = path.join(serverDir, "..", "agent");
const gatewayCalls: any[] = [];
/** The Authorization header of every AI call: only the Outpost gateway has the key. */
const gatewayAuth: string[] = [];

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

/**
 * Fake /v1/respond: asks for write_file <name>.md (through the MCP bridge), then finishes
 * once a tool result came back. The key may use the small and medium models.
 */
function startFakeGateway(port: number) {
  return new Promise<http.Server>((resolve) => {
    const srv = http.createServer((req, res) => {
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      if (req.url === "/health") return json(200, { ok: true, app_enabled: true, models: ["small", "medium"], account: { usable: true } });
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const parsed = JSON.parse(body);
        gatewayCalls.push(parsed);
        gatewayAuth.push(String(req.headers.authorization));
        const last = parsed.input.at(-1).content as string;
        const instruction = parsed.input.filter((m: any) => m.role === "user" && !m.content.startsWith("TOOL")).at(-1).content as string;
        const name = /named (\w+)/.exec(instruction)?.[1] ?? "E2E";
        const del = /^Delete (\S+)/.exec(instruction)?.[1];
        const gitRepo = /^Git status of (\S+)/.exec(instruction)?.[1];
        const command = /^Run (.+)$/.exec(instruction)?.[1]?.split(" ");
        // "Keep listing": never finishes, each step a little different (so it is not a repeat).
        const looping = instruction === "Keep listing";
        // "Serve <script> on <port> with <python>": start it, check it answers, then finish.
        const serve = /^Serve (\S+) on (\d+) with (\S+)$/.exec(instruction);
        const listed = parsed.input.filter((m: any) => m.content.startsWith("TOOL RESULT")).length;
        const reply = serve
          ? listed === 0
            ? { action: "call_tool", tool: "start_process", arguments: JSON.stringify({ program: serve[3], args: [serve[1], serve[2]] }), message: "Starting it." }
            : listed === 1
              ? { action: "call_tool", tool: "http_check", arguments: JSON.stringify({ port: Number(serve[2]), path: "/", expect: "hello", wait_seconds: 10 }), message: "Checking." }
              : { action: "finish", tool: "", arguments: "{}", message: "It answers." }
          : looping
          ? { action: "call_tool", tool: "list_directory", arguments: JSON.stringify({ path: listed % 2 ? "." : "./" }), message: `Listing ${listed}.` }
          : last.startsWith("TOOL RESULT")
          ? { action: "finish", tool: "", arguments: "{}", message: "Done." }
          : command
            ? { action: "call_tool", tool: "run_command", arguments: JSON.stringify({ program: command[0], args: command.slice(1) }), message: "Running it." }
          : gitRepo
            ? { action: "call_tool", tool: "git_status", arguments: JSON.stringify({ repo_path: gitRepo }), message: "Checking." }
            : del
            ? { action: "call_tool", tool: "delete_path", arguments: JSON.stringify({ path: del }), message: "Deleting it." }
            : { action: "call_tool", tool: "write_file", arguments: JSON.stringify({ path: `${name}.md`, content: `hello from ${name}` }), message: "Creating it." };
        json(200, {
          id: "x",
          model: parsed.model,
          output_text: JSON.stringify(reply),
          output_json: reply,
          usage: { input_tokens: 100, output_tokens: 10, cached_tokens: 40 },
        });
      });
    });
    srv.listen(port, "127.0.0.1", () => resolve(srv));
  });
}

/** Resolves once the process has printed `ready`. */
function waitFor(proc: ChildProcess, ready: string, what: string) {
  let log = "";
  return new Promise<void>((resolve, reject) => {
    const onData = (d: Buffer) => {
      log += d.toString();
      if (log.includes(ready)) resolve();
    };
    proc.stdout!.on("data", onData);
    proc.stderr!.on("data", onData);
    proc.on("exit", (code) => reject(new Error(`${what} exited ${code}:\n${log}`)));
    setTimeout(() => reject(new Error(`${what} did not get ready:\n${log}`)), 15_000);
  });
}

/** The gateway, ready once the agent (already running, or started by the first call) has connected. */
async function startServer() {
  server = spawn(process.execPath, ["dist/main.js"], { cwd: serverDir, env: serverEnv, stdio: ["ignore", "pipe", "pipe"] });
  const linked = waitFor(server, "Agent connected", "gateway");
  if (!agent) spawnAgent();
  await linked.catch((err) => {
    throw new Error(`${err.message}\n--- agent ---\n${agentLog}`);
  });
}

async function stopServer() {
  const exited = new Promise((r) => server.once("exit", r));
  server.kill();
  await exited;
}

beforeAll(async () => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-e2e-"));
  root = path.join(base, "sandbox");
  audit = path.join(base, "logs", "audit.jsonl");
  agentAudit = path.join(base, "logs", "agent-audit.jsonl");
  fs.mkdirSync(root);
  const [gwPort, port] = [await freePort(), await freePort()];
  agentPort = await freePort();
  // The agent reaches the gateway through a proxy the tests can cut, to drop the link without stopping either side.
  proxy = await startProxy(agentPort);
  const enrolFile = path.join(base, "data", "agent-enrol");
  gateway = await startFakeGateway(gwPort);
  origin = `http://localhost:${port}`;
  passkeyOrigin = origin;
  // The gateway: users, conversations, the admin API. No AI key, no folders.
  serverEnv = {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    OUTPOST_AUDIT_LOG: audit,
    // Always a temp database: never the repo's data/outpost.db.
    OUTPOST_DB: path.join(base, "data", "outpost.db"),
    OUTPOST_USERNAME: "tester",
    OUTPOST_PASSWORD_HASH: await hashPassword(PASSWORD),
    OUTPOST_PORT: String(port),
    OUTPOST_AGENT_PORT: String(agentPort),
    // No server enrolled at first start: the gateway leaves a one-time code here for the local agent.
    OUTPOST_AGENT_ENROL_FILE: enrolFile,
    OUTPOST_LINK_GRACE_MS: "3000",
    OUTPOST_LINK_HEARTBEAT_MS: "1000",
    OUTPOST_WEB_DIR: path.join(base, "no-web"),
    OUTPOST_WS_HEARTBEAT_MS: "300",
    // The AI key lives here, on the gateway, which calls the AI for the agent.
    AI_GATEWAY_URL: `http://127.0.0.1:${gwPort}`,
    AI_GATEWAY_KEY: "air_test",
  };
  // The agent: the folders, the tools and undo; no AI key. It dials the gateway.
  agentEnv = {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    OUTPOST_ALLOWED_ROOT: root,
    OUTPOST_AGENT_AUDIT_LOG: agentAudit,
    OUTPOST_AGENT_DB: path.join(base, "agent-data", "agent.db"),
    OUTPOST_SNAPSHOTS_DIR: path.join(base, "agent-data", "snapshots"),
    OUTPOST_GATEWAY_LINK: `wss://localhost:${proxy.port}/agent`,
    OUTPOST_AGENT_ENROL_FILE: enrolFile,
    OUTPOST_AGENT_IDENTITY_DIR: path.join(base, "agent-data", "identity"),
    OUTPOST_LINK_GRACE_MS: "3000",
    OUTPOST_LINK_HEARTBEAT_MS: "1000",
    // Renew at every connection, so renewal and switching certificates are always exercised.
    OUTPOST_RENEW_BEFORE_HOURS: "100000",
    OUTPOST_RECONNECT_MAX_MS: "500",
    // Passkey signatures from the test's "browser": this run tests the passkey path (servers default to a click).
    OUTPOST_SIGNED_APPROVALS: "required",
    OUTPOST_APPROVAL_ORIGINS: origin,
    // No sandbox, so this runs on any test machine; the bubblewrap sandbox has its own tests on Linux.
    OUTPOST_COMMAND_SANDBOX: "none",
    // The repository's own mcp.json (the Git server), so the policy tested is the real one.
    OUTPOST_MCP_CONFIG: path.join(serverDir, "..", "..", "mcp.json"),
  };
  await startServer();
}, 30_000);

afterAll(async () => {
  server?.kill();
  agent?.kill();
  proxy?.close();
  await new Promise((r) => gateway?.close(r));
  await new Promise((r) => setTimeout(r, 300));
  fs.rmSync(base, { recursive: true, force: true });
});

const login = (body: unknown, headers: Record<string, string> = { origin }) =>
  fetch(`${origin}/api/login`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

async function loginCookie(username: string, password: string) {
  const res = await login({ username, password });
  expect(res.status).toBe(200);
  return (res.headers.get("set-cookie") ?? "").split(";")[0]!;
}

const api = (method: string, url: string, cookie: string, body?: unknown, headers: Record<string, string> = { origin }) =>
  fetch(`${origin}${url}`, {
    method,
    headers: { cookie, ...(body ? { "content-type": "application/json" } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });

function openSocket(cookie: string | null, wsOrigin = origin) {
  const ws = new WebSocket(`${origin.replace("http", "ws")}/ws`, {
    headers: { origin: wsOrigin, ...(cookie ? { cookie } : {}) },
  });
  const inbox: any[] = [];
  const waiters: Array<{ match: (m: any) => boolean; from: number; resolve: (m: any) => void }> = [];
  ws.on("message", (d) => {
    const m = JSON.parse(d.toString());
    inbox.push(m);
    for (const w of [...waiters]) {
      if (inbox.length - 1 >= w.from && w.match(m)) {
        waiters.splice(waiters.indexOf(w), 1);
        w.resolve(m);
      }
    }
  });
  /** The first matching message from index `from` on (default: from now on). */
  const next = (match: (m: any) => boolean, from = inbox.length, ms = 10_000) =>
    new Promise<any>((resolve, reject) => {
      const found = inbox.slice(from).find(match);
      if (found) return resolve(found);
      waiters.push({ match, from, resolve });
      setTimeout(() => reject(new Error(`timed out; got ${JSON.stringify(inbox.map((m) => m.type))}`)), ms);
    });
  const opened = new Promise((r) => ws.once("open", r));
  const send = async (msg: unknown) => {
    await opened;
    ws.send(typeof msg === "string" ? msg : JSON.stringify(msg));
  };
  return { ws, inbox, next, send };
}

const refusedStatus = (cookie: string | null, wsOrigin = origin) =>
  new Promise<number>((resolve) => {
    const { ws } = openSocket(cookie, wsOrigin);
    ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
    ws.on("open", () => resolve(101));
    ws.on("error", () => undefined);
  });

/** Wait until the running instruction has ended: its reply, then busy false after it. */
async function finished(s: ReturnType<typeof openSocket>) {
  await s.next((m) => m.type === "reply", 0);
  const at = s.inbox.findLastIndex((m) => m.type === "reply");
  await s.next((m) => m.type === "busy" && !m.busy, at);
}

/** Open a conversation in a tab and wait until its whole timeline has been replayed (busy comes last). */
async function openConversation(s: ReturnType<typeof openSocket>, id: string) {
  const mark = s.inbox.length;
  await s.send({ type: "open", id });
  await s.next((m) => m.type === "conversation" && m.conversation?.id === id, mark);
  await s.next((m) => m.type === "busy", mark);
}

describe("Outpost server end to end", () => {
  let cookie = "";
  let firstId = "";

  it("sets security headers", async () => {
    const res = await fetch(`${origin}/api/me`);
    expect(res.status).toBe(401);
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("refuses login from another site's origin", async () => {
    expect((await login({ username: "tester", password: PASSWORD }, { origin: "https://evil.example" })).status).toBe(403);
  });

  it("refuses a wrong password", async () => {
    expect((await login({ username: "tester", password: "wrong wrong wrong" })).status).toBe(401);
  });

  it("logs in the first admin (from .env) with an httpOnly, SameSite=Strict cookie", async () => {
    const res = await login({ username: "tester", password: PASSWORD });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ user: "tester", role: "admin" });
    const set = res.headers.get("set-cookie") ?? "";
    expect(set).toMatch(/HttpOnly/i);
    expect(set).toMatch(/SameSite=Strict/i);
    cookie = set.split(";")[0]!;
    expect((await fetch(`${origin}/api/me`, { headers: { cookie } })).status).toBe(200);
  });

  it("refuses the WebSocket without login, or from another origin", async () => {
    expect(await refusedStatus(null)).toBe(401);
    expect(await refusedStatus(cookie, "https://evil.example")).toBe(403);
  });

  it("keeps an idle, healthy socket open across several heartbeats", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    let pings = 0;
    let closed: number | null = null;
    s.ws.on("ping", () => pings++);
    s.ws.on("close", (code) => (closed = code));
    await new Promise((r) => setTimeout(r, 1_500)); // 5 heartbeats of 300 ms
    expect(closed).toBeNull();
    expect(pings).toBeGreaterThanOrEqual(3);
    s.ws.close();
  });

  it("closes a socket that stops answering pings", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    // Stop the automatic pong reply, as a frozen or vanished browser would.
    (s.ws as any).pong = () => undefined;
    const code = await new Promise<number>((r) => s.ws.on("close", r));
    expect(code).toBe(1006);
  });

  it("says hello with the role, the models offered, and an empty list", async () => {
    const s = openSocket(cookie);
    const hello = await s.next((m) => m.type === "hello", 0);
    expect(hello).toMatchObject({ user: "tester", role: "admin" });
    // The first workspace comes from OUTPOST_ALLOWED_ROOT; users see its name, never its path.
    expect(hello.workspaces).toEqual([{ id: 1, name: "sandbox", mode: "write", maxMode: "risky", available: true, archived: false }]);
    expect(JSON.stringify(hello)).not.toContain(base);
    // The key may use small and medium (from /health); the admin allowed everything.
    expect(hello.models).toEqual({ allowed: ["small", "medium"], default: "small" });
    expect((await s.next((m) => m.type === "conversation_list", 0)).items).toEqual([]);
    s.ws.close();
  });

  it("adds a passkey for approvals only with a one-time code made on the server", async () => {
    const first = await (await api("GET", "/api/passkeys", cookie)).json();
    expect(first).toEqual({ required: true, origins: [origin], items: [] });

    // Without a code from the server, nothing is added.
    expect((await api("POST", "/api/passkeys", cookie, passkey.registration("tester", "Laptop", "2222-3333-4444"))).status).toBe(403);
    const made = await agentCli(["passkey-code", "tester"]);
    expect(made.code).toBe(0);
    const code = made.out.match(/[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}/)![0];
    // The code is tied to the user and the key: a gateway swapping in its own key can't use it.
    const intruder = new FakePasskey();
    expect((await api("POST", "/api/passkeys", cookie, { ...passkey.registration("tester", "Laptop", code), publicKey: intruder.spki })).status).toBe(403);
    expect((await api("POST", "/api/passkeys", cookie, { ...passkey.registration("tester", "Laptop", code), alg: 7 })).status).toBe(403);
    const added = await api("POST", "/api/passkeys", cookie, passkey.registration("tester", "Laptop", code));
    expect(added.status).toBe(201);
    expect((await api("POST", "/api/passkeys", cookie, intruder.registration("tester", "Other", code))).status).toBe(403); // used
    const listed = await (await api("GET", "/api/passkeys", cookie)).json();
    expect(listed.items).toEqual([expect.objectContaining({ id: passkey.id, name: "Laptop", lastUsed: null })]);
    expect((await agentCli(["passkeys"])).out).toContain("tester\tLaptop");
    expect(fs.readFileSync(agentAudit, "utf8")).not.toContain(code);
  });

  it("starts a saved conversation with the first instruction, with an approval", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "conversation_list", 0);

    await s.send({ type: "instruction", text: "Write a file named First", model: "small", mode: "ask" });
    const conv = await s.next((m) => m.type === "conversation" && m.conversation, 0);
    firstId = conv.conversation.id;
    expect(conv.conversation.model).toBe("small");
    expect(conv.conversation.workspaceId).toBe(1);
    const approval = await s.next((m) => m.type === "approval_request", 0);
    expect(approval.preview).toMatchObject({ action: "Create file", target: "First.md", detail: "hello from First" });
    expect(approval.undo).toEqual({ available: true });
    expect(fs.existsSync(path.join(root, "First.md"))).toBe(false); // nothing before approval

    // Another tab sees it in the list, opens it, and gets the open approval replayed.
    const tab2 = openSocket(cookie);
    const list = await tab2.next((m) => m.type === "conversation_list" && m.items.length === 1, 0);
    expect(list.items[0]).toMatchObject({ id: firstId, title: "Write a file named First", busy: true });
    await tab2.send({ type: "open", id: firstId });
    const replayed = await tab2.next((m) => m.type === "approval_request", 0);
    expect(replayed.id).toBe(approval.id);
    expect(tab2.inbox.some((m) => m.type === "user_message")).toBe(true);
    tab2.ws.close();

    // The approval asks for this user's passkey; approving without it, or with another key, is refused and it stays open.
    expect(approval.signing).toEqual({ challenge: expect.any(String), credentials: [passkey.id] });
    let mark = s.inbox.length;
    await s.send({ type: "approval", id: approval.id, approved: true });
    expect((await s.next((m) => m.type === "error", mark)).message).toMatch(/needs your passkey/);
    mark = s.inbox.length;
    const stranger = new FakePasskey();
    await s.send({ type: "approval", id: approval.id, approved: true, assertion: { ...stranger.sign(approval.signing.challenge, { origin }), id: passkey.id } });
    expect((await s.next((m) => m.type === "error", mark)).message).toMatch(/not valid/);
    mark = s.inbox.length;
    await s.send({ type: "approval", id: approval.id, approved: true, assertion: passkey.sign(approval.signing.challenge, { origin: "https://evil.example" }) });
    expect((await s.next((m) => m.type === "error", mark)).message).toMatch(/doesn't accept/);
    expect(s.inbox.some((m) => m.type === "approval_closed")).toBe(false);
    expect(fs.existsSync(path.join(root, "First.md"))).toBe(false);

    await approve(s, approval);
    const reply = await s.next((m) => m.type === "reply", 0);
    expect(reply).toMatchObject({ status: "finished", text: "Done.", usage: { input: 200, output: 20, cached: 80 } });
    expect(fs.readFileSync(path.join(root, "First.md"), "utf8")).toBe("hello from First");

    // Tokens are added up on the conversation.
    const after = await s.next((m) => m.type === "conversation_list" && m.items[0]?.tokens.input === 200 && !m.items[0].busy, 0);
    expect(after.items[0].tokens).toEqual({ input: 200, output: 20, cached: 80 });

    // The approval was single-use.
    await approve(s, approval);
    await s.next((m) => m.type === "error" && m.message.includes("no longer open"), 0);

    // Malformed messages are refused, not crashed on.
    await s.send("not json");
    await s.send({ type: "instruction", text: "" });
    await s.send({ type: "open", id: "not-a-uuid" });
    await s.next((m) => m.type === "error" && m.message === "Message not understood.", 0);
    s.ws.close();
  });

  it("undoes an approved change, once, and only from its own conversation", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    await s.send({ type: "instruction", text: "Write a file named Undoable", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", 0);
    await approve(s, approval);
    const { change } = await s.next((m) => m.type === "change", 0);
    expect(change).toMatchObject({ tool: "write_file", files: [{ path: "Undoable.md", status: "added" }], createdDirs: [] });
    await s.next((m) => m.type === "reply", 0);
    await finished(s);
    expect(fs.readFileSync(path.join(root, "Undoable.md"), "utf8")).toBe("hello from Undoable");

    // Not from another conversation.
    const other = openSocket(cookie);
    await other.next((m) => m.type === "hello", 0);
    await openConversation(other, firstId);
    await other.send({ type: "undo", id: change.id });
    await other.next((m) => m.type === "error" && m.message.includes("not part of this conversation"), 0);
    other.ws.close();
    expect(fs.existsSync(path.join(root, "Undoable.md"))).toBe(true);

    await s.send({ type: "undo", id: change.id });
    const undone = await s.next((m) => m.type === "change_undone", 0);
    expect(undone.id).toBe(change.id);
    expect(fs.existsSync(path.join(root, "Undoable.md"))).toBe(false);
    await s.send({ type: "undo", id: change.id });
    await s.next((m) => m.type === "error" && m.message.includes("already undone"), 0);

    // The undo is part of the conversation's saved timeline.
    const conv = s.inbox.find((m) => m.type === "conversation" && m.conversation).conversation.id;
    const tab = openSocket(cookie);
    await tab.next((m) => m.type === "hello", 0);
    await openConversation(tab, conv);
    expect(tab.inbox.filter((m) => m.type === "change" || m.type === "change_undone").map((m) => m.type)).toEqual(["change", "change_undone"]);
    tab.ws.close();
    s.ws.close();
  });

  it("deletes only after approval, and the delete can be undone", async () => {
    fs.mkdirSync(path.join(root, "old", "empty"), { recursive: true });
    fs.writeFileSync(path.join(root, "old", "notes.md"), "old notes");
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    const callsBefore = gatewayCalls.length;
    await s.send({ type: "instruction", text: "Delete old", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", 0);
    expect(gatewayCalls[callsBefore].instructions).toContain("- delete_path{");
    // The AI is told the working folder's real path, and to ignore other machines' details.
    expect(gatewayCalls[callsBefore].instructions).toContain(`Your working folder on this server is ${fs.realpathSync.native(root)}.`);
    expect(gatewayCalls[callsBefore].instructions).toMatch(/belong to another machine, not this server/);
    expect(approval.preview).toMatchObject({ action: "Delete folder", target: "old", warning: "Deletes 1 file and 1 folder inside it." });
    expect(approval.undo).toEqual({ available: true });
    expect(fs.existsSync(path.join(root, "old", "notes.md"))).toBe(true); // nothing before approval

    await approve(s, approval);
    const { change } = await s.next((m) => m.type === "change", 0);
    expect(change.files).toEqual([{ path: "old/notes.md", status: "deleted" }]);
    await finished(s);
    expect(fs.existsSync(path.join(root, "old"))).toBe(false);

    await s.send({ type: "undo", id: change.id });
    await s.next((m) => m.type === "change_undone", 0);
    expect(fs.readFileSync(path.join(root, "old", "notes.md"), "utf8")).toBe("old notes");
    expect(fs.existsSync(path.join(root, "old", "empty"))).toBe(true);

    // Protected names are never deleted, so the user isn't even asked.
    fs.writeFileSync(path.join(root, "old", ".env"), "S=1");
    await s.send({ type: "instruction", text: "Delete old", mode: "ask" });
    const blocked = await s.next((m) => m.type === "step" && m.step.kind === "blocked", 0);
    expect(blocked.step.text).toMatch(/protected/);
    await s.next((m) => m.type === "reply", 0);
    expect(s.inbox.filter((m) => m.type === "approval_request")).toHaveLength(1);
    expect(fs.existsSync(path.join(root, "old", ".env"))).toBe(true);
    s.ws.close();
  });

  it("asks only for risky changes by default; Auto and Plan only change what runs", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    // A new conversation without a mode: "Ask for risky only".
    await s.send({ type: "instruction", text: "Write a file named Modes" });
    const auto = await s.next((m) => m.type === "step" && m.step.kind === "auto", 0);
    expect(auto.step.text).toMatch(/ran without asking \(Ask for risky only\)/);
    await s.next((m) => m.type === "change", 0);
    await finished(s);
    expect(s.inbox.some((m) => m.type === "approval_request")).toBe(false);
    expect(fs.existsSync(path.join(root, "Modes.md"))).toBe(true);
    const conv = s.inbox.findLast((m) => m.type === "conversation").conversation;
    expect(conv).toMatchObject({ mode: "risky", autoUntil: null });
    expect(conv).not.toHaveProperty("autoReturn");

    // Deleting is risky: still asked.
    fs.mkdirSync(path.join(root, "gone"));
    fs.writeFileSync(path.join(root, "gone", "a.md"), "a");
    let mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Delete gone" });
    const ask = await s.next((m) => m.type === "approval_request", mark);
    await s.send({ type: "approval", id: ask.id, approved: false });
    await s.next((m) => m.type === "reply", mark);
    expect(fs.existsSync(path.join(root, "gone", "a.md"))).toBe(true);

    // Auto is above this workspace's default limit until an admin raises it.
    const patch = (body: object) => api("PATCH", "/api/admin/workspaces/1", cookie, { confirmPassword: PASSWORD, ...body });
    await s.send({ type: "set_mode", mode: "auto", minutes: 15 });
    expect((await s.next((m) => m.type === "error", mark)).message).toContain("doesn't allow");
    expect((await patch({ maxMode: "auto" })).status).toBe(200);
    mark = s.inbox.length;

    // Auto needs a time, then runs even the delete without asking (it can still be undone).
    await s.send({ type: "set_mode", mode: "auto" });
    const noTime = await s.next((m) => m.type === "error", mark);
    expect(noTime.message).toContain("how long");

    // The gateway's word isn't enough: without a grant signed by the passkey, the agent runs it as Ask for risky only.
    await s.send({ type: "set_mode", mode: "auto", minutes: 15 });
    await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "auto", mark);
    mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Delete gone" });
    await s.next((m) => m.type === "step" && m.step.kind === "mode" && /not confirmed with your passkey/.test(m.step.text), mark);
    const unsigned = await s.next((m) => m.type === "approval_request", mark);
    await s.send({ type: "approval", id: unsigned.id, approved: false });
    await s.next((m) => m.type === "reply", mark);
    expect(fs.existsSync(path.join(root, "gone", "a.md"))).toBe(true);

    // Signed for this workspace and time: the agent grants it.
    const ch = await (await api("POST", "/api/auto/challenge", cookie, { workspace: 1, minutes: 15 })).json();
    expect(ch).toEqual({ required: true, challenge: expect.any(String), credentials: [passkey.id] });
    expect((await api("POST", "/api/auto/grant", cookie, { workspace: 1, minutes: 30, challenge: ch.challenge, assertion: passkey.sign(ch.challenge, { origin }) })).status).toBe(403);
    const ch2 = await (await api("POST", "/api/auto/challenge", cookie, { workspace: 1, minutes: 15 })).json();
    const granted = await api("POST", "/api/auto/grant", cookie, { workspace: 1, minutes: 15, challenge: ch2.challenge, assertion: passkey.sign(ch2.challenge, { origin }) });
    expect(granted.status).toBe(200);
    expect(Date.parse((await granted.json()).until) - Date.now()).toBeGreaterThan(14 * 60_000);
    mark = s.inbox.length;
    await s.send({ type: "set_mode", mode: "risky" });
    await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "risky", mark);
    mark = s.inbox.length;
    await s.send({ type: "set_mode", mode: "auto", minutes: 15 });
    const listed = await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "auto", mark);
    const until = Date.parse(listed.items.find((c: any) => c.id === conv.id).autoUntil);
    expect(until - Date.now()).toBeGreaterThan(14 * 60_000);
    await s.next((m) => m.type === "step" && m.step.kind === "mode" && /Auto for 15 minutes/.test(m.step.text), mark);
    mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Delete gone" });
    await s.next((m) => m.type === "step" && m.step.kind === "auto" && /\(Auto\)/.test(m.step.text), mark);
    const { change } = await s.next((m) => m.type === "change", mark);
    await s.next((m) => m.type === "reply", mark);
    expect(s.inbox.slice(mark).some((m) => m.type === "approval_request")).toBe(false);
    expect(fs.existsSync(path.join(root, "gone"))).toBe(false);
    await s.send({ type: "undo", id: change.id });
    await s.next((m) => m.type === "change_undone", mark);
    expect(fs.existsSync(path.join(root, "gone", "a.md"))).toBe(true);

    // Plan only: no tool that changes anything is offered, and the AI is told why.
    await s.send({ type: "set_mode", mode: "plan" });
    await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "plan", mark);
    mark = s.inbox.length;
    const calls = gatewayCalls.length;
    await s.send({ type: "instruction", text: "Write a file named Planned" });
    await s.next((m) => m.type === "reply", mark);
    expect(gatewayCalls[calls].instructions).toContain("Plan only:");
    expect(gatewayCalls[calls].instructions).not.toContain("- write_file{");
    expect(fs.existsSync(path.join(root, "Planned.md"))).toBe(false);

    // A lower limit lowers the conversation, and modes above it are refused.
    await s.send({ type: "set_mode", mode: "auto", minutes: 30 });
    await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "auto", mark);
    expect((await patch({ maxMode: "ask" })).status).toBe(200);
    await s.next((m) => m.type === "conversation_list" && m.items.find((c: any) => c.id === conv.id)?.mode === "ask", mark);
    await s.next((m) => m.type === "step" && m.step.kind === "mode" && /lowered/.test(m.step.text), mark);
    await s.send({ type: "set_mode", mode: "risky" });
    await s.next((m) => m.type === "error" && m.message.includes("doesn't allow"), mark);
    mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Limited" });
    const asked = await s.next((m) => m.type === "approval_request", mark);
    await s.send({ type: "approval", id: asked.id, approved: false });
    await s.next((m) => m.type === "reply", mark);
    expect((await patch({ maxMode: "risky" })).status).toBe(200);
    expect((await patch({ maxMode: "sometimes" })).status).toBe(400);
    s.ws.close();
  });

  it("switches the model of a conversation, only to an allowed one", async () => {
    const s = openSocket(cookie);
    await openConversation(s, firstId);

    await s.send({ type: "set_model", model: "high" }); // the key may not use it
    await s.next((m) => m.type === "error" && m.message.includes("not allowed"), 0);

    await s.send({ type: "set_model", model: "medium" });
    await s.next((m) => m.type === "conversation_list" && m.items[0]?.model === "medium", 0);

    const before = gatewayCalls.length;
    const mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Second", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", mark);
    expect(gatewayCalls[before].model).toBe("medium");
    // The history went along: the first instruction is in this call's input.
    expect(JSON.stringify(gatewayCalls[before].input)).toContain("Write a file named First");
    await s.send({ type: "approval", id: approval.id, approved: false });
    await s.next((m) => m.type === "reply", mark);
    s.ws.close();
  });

  it("survives a restart; an approval open at the restart comes back expired", async () => {
    const s = openSocket(cookie);
    await openConversation(s, firstId);
    const mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Third", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", mark);

    const closed = new Promise((r) => s.ws.once("close", r));
    await stopServer();
    await closed;
    await startServer();

    cookie = await loginCookie("tester", PASSWORD); // sessions are in memory: log in again
    const t = openSocket(cookie);
    const list = await t.next((m) => m.type === "conversation_list", 0);
    const first = list.items.find((c: any) => c.id === firstId);
    expect(first.tokens.input).toBeGreaterThanOrEqual(400);

    await t.send({ type: "open", id: firstId });
    const busy = await t.next((m) => m.type === "busy", 0);
    expect(busy.busy).toBe(false);
    expect(t.inbox.filter((m) => m.type === "user_message")).toHaveLength(3);
    expect(t.inbox.find((m) => m.type === "approval_closed" && m.id === approval.id)?.outcome).toBe("expired");
    expect(t.inbox.filter((m) => m.type === "reply").at(-1)).toMatchObject({ status: "stopped", text: expect.stringMatching(/restarted|shut down/) });

    await approve(t, approval);
    await t.next((m) => m.type === "error" && m.message.includes("no longer open"), 0);
    expect(fs.existsSync(path.join(root, "Third.md"))).toBe(false);
    t.ws.close();
  });

  it("refuses an agent without a certificate from this gateway's CA", async () => {
    const { generateKeyPairSync } = await import("node:crypto");
    const { issue } = await import("../src/link/x509.js");
    const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const now = Date.now();
    const self = { name: "Not Outpost", key: kp.privateKey, publicKey: kp.publicKey };
    const foreign = issue({ subject: "intruder", publicKey: kp.publicKey, notBefore: new Date(now - 60_000), notAfter: new Date(now + 3600_000), issuer: self, kind: "client" });
    const tryLink = (opts: object) =>
      new Promise<number>((resolve) => {
        const ws = new WebSocket(`wss://127.0.0.1:${agentPort}/agent`, { rejectUnauthorized: false, ...opts });
        ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
        ws.on("open", () => resolve(101));
        ws.on("error", () => resolve(-1));
      });
    expect(await tryLink({})).toBe(401);
    expect(await tryLink({ key: kp.privateKey.export({ type: "pkcs8", format: "pem" }), cert: foreign.pem })).toBe(401);
    // Plain ws:// gets nowhere either.
    expect(await new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${agentPort}/agent`);
      ws.on("open", () => resolve("open"));
      ws.on("error", () => resolve("refused"));
      ws.on("unexpected-response", () => resolve("refused"));
    })).toBe("refused");
    const lines = fs.readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const refused = lines.filter((l) => l.type === "agent_refused").map((l) => l.reason);
    expect(refused).toContain("no certificate");
    expect(refused).toContain("certificate not from this gateway");
  });

  it("a dropped link resumes: an approval given while it was down still runs", async () => {
    const s = openSocket(cookie);
    await openConversation(s, firstId);
    const mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Resumed", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", mark);

    proxy.cut();
    await s.next((m) => m.type === "gateway" && !m.status.usable, mark);
    await approve(s, approval);
    // The agent dials again within the grace period; the answer reaches it and the instruction finishes.
    const reply = await s.next((m) => m.type === "reply", mark);
    expect(reply).toMatchObject({ status: "finished" });
    expect(fs.readFileSync(path.join(root, "Resumed.md"), "utf8")).toBe("hello from Resumed");
    const lines = fs.readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines.some((l) => l.type === "agent_resumed")).toBe(true);
    // The certificate was renewed on connecting, and the new one is what it came back with.
    expect(lines.some((l) => l.type === "agent_renewed")).toBe(true);
    s.ws.close();
  });

  it("losing the agent stops a running instruction and makes workspaces unavailable until it is back", async () => {
    const s = openSocket(cookie);
    await openConversation(s, firstId);
    const mark = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Orphan", mode: "ask" });
    const approval = await s.next((m) => m.type === "approval_request", mark);

    await killAgent();
    // After the grace period, the instruction stops.
    const reply = await s.next((m) => m.type === "reply", mark);
    expect(reply).toMatchObject({ status: "stopped", text: expect.stringMatching(/Lost the connection to the server's agent/) });
    expect((await s.next((m) => m.type === "approval_closed" && m.id === approval.id, mark)).outcome).toBe("stopped");
    const offline = await s.next((m) => m.type === "workspaces" && m.items.every((w: any) => !w.available), mark);
    expect(offline.items.length).toBeGreaterThan(0);
    expect((await s.next((m) => m.type === "gateway" && !m.status.usable, mark)).status.reason).toMatch(/not connected/);

    // Nothing runs, and the file browser can't read, while it is away.
    const m2 = s.inbox.length;
    await s.send({ type: "instruction", text: "Write a file named Nope" });
    await s.next((m) => m.type === "error" && /not connected/.test(m.message), m2);
    expect((await api("GET", "/api/workspaces/1/files", cookie)).status).toBe(503);
    expect(fs.existsSync(path.join(root, "Orphan.md"))).toBe(false);

    // It dials back in on its own; everything works again.
    spawnAgent();
    await s.next((m) => m.type === "workspaces" && m.items.some((w: any) => w.id === 1 && w.available), mark);
    expect((await api("GET", "/api/workspaces/1/files", cookie)).status).toBe(200);
    s.ws.close();
  });

  it("enrolment codes are shown once, checked against the CA, used once; revoking cuts the server off", async () => {
    const before = await (await api("GET", "/api/admin/agents", cookie)).json();
    expect(before.items).toEqual([expect.objectContaining({ name: "This computer", status: "active", connected: true })]);
    expect(JSON.stringify(before)).not.toMatch(/serial/i);
    expect(fs.existsSync(agentEnv.OUTPOST_AGENT_ENROL_FILE!)).toBe(false); // used and removed

    expect((await api("POST", "/api/admin/agents", cookie, { name: "Second", confirmPassword: "wrong" })).status).toBe(403);
    const created = await api("POST", "/api/admin/agents", cookie, { name: "Second", confirmPassword: PASSWORD });
    expect(created.status).toBe(201);
    const { code } = await created.json();
    expect(code).toMatch(/^outpost1\./);

    // Already enrolled: refused without --replace.
    expect((await agentCli(["enrol", code])).out).toMatch(/Already enrolled/);
    // A code whose CA fingerprint doesn't match the gateway: refused before the code is sent, so it still works after.
    const { decodeEnrolment, encodeEnrolment } = await import("@outpost/shared");
    const real = decodeEnrolment(code)!;
    const forged = encodeEnrolment({ ...real, ca: real.ca.replace(/^../, real.ca.startsWith("00") ? "11" : "00") });
    const dir2 = path.join(base, "agent-data", "identity-2");
    const env2 = { ...agentEnv, OUTPOST_AGENT_IDENTITY_DIR: dir2 };
    const bad = await agentCli(["enrol", forged], env2);
    expect(bad.code).not.toBe(0);
    expect(bad.out).toMatch(/Not sending the code: its CA is not the one in the code/);

    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    const mark = s.inbox.length;
    const ok = await agentCli(["enrol", code], env2);
    expect(ok.out).toMatch(/Enrolled as "Second"/);
    expect((await agentCli(["enrol", code, "--replace"], env2)).out).toMatch(/unknown, used or expired/);

    // One server for now: the new one replaced the running agent, which is cut off at once.
    await s.next((m) => m.type === "workspaces" && m.items.every((w: any) => !w.available), mark);
    const after = await (await api("GET", "/api/admin/agents", cookie)).json();
    expect(after.items.find((a: any) => a.name === "This computer")).toMatchObject({ status: "revoked", connected: false });
    expect(after.items.find((a: any) => a.name === "Second")).toMatchObject({ status: "active" });
    await until(() => /ended this agent's access|refused this agent's certificate/.test(agentLog));

    // The new identity connects.
    await killAgent();
    agentEnv = env2;
    spawnAgent();
    await s.next((m) => m.type === "workspaces" && m.items.some((w: any) => w.id === 1 && w.available), mark);

    // An admin revokes it: cut off at once, and its certificate no longer gets in.
    const second = after.items.find((a: any) => a.name === "Second");
    expect((await api("POST", `/api/admin/agents/${second.id}/revoke`, cookie, { confirmPassword: "wrong" })).status).toBe(403);
    const m2 = s.inbox.length;
    expect((await api("POST", `/api/admin/agents/${second.id}/revoke`, cookie, { confirmPassword: PASSWORD })).status).toBe(201);
    await s.next((m) => m.type === "workspaces" && m.items.every((w: any) => !w.available), m2);

    // Enrol again with a fresh code (replacing the revoked identity) and carry on.
    await killAgent();
    const again = await (await api("POST", "/api/admin/agents", cookie, { name: "This computer", confirmPassword: PASSWORD })).json();
    expect((await agentCli(["enrol", again.code, "--replace"])).out).toMatch(/Enrolled/);
    spawnAgent();
    await s.next((m) => m.type === "workspaces" && m.items.some((w: any) => w.id === 1 && w.available), m2);
    s.ws.close();

    const lines = fs.readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    for (const t of ["agent_enrolled", "agent_enrol_refused", "admin_agent_code_created", "admin_agent_revoked"]) expect(lines.map((l) => l.type)).toContain(t);
    expect(JSON.stringify(lines)).not.toContain(real.code); // codes are never logged
  });

  it("renames, exports and deletes a conversation", async () => {
    expect((await api("PATCH", `/api/conversations/${firstId}`, cookie, { title: "Files test" })).status).toBe(200);
    const exp = await api("GET", `/api/conversations/${firstId}/export`, cookie);
    expect(exp.status).toBe(200);
    expect(exp.headers.get("content-disposition")).toContain('filename="Files test.md"');
    const md = await exp.text();
    expect(md).toContain("# Files test");
    expect(md).toContain("Write a file named First");

    // A tab showing it is told when it is deleted.
    const s = openSocket(cookie);
    await openConversation(s, firstId);
    const mark = s.inbox.length;
    expect((await api("DELETE", `/api/conversations/${firstId}`, cookie)).status).toBe(200);
    await s.next((m) => m.type === "conversation" && m.conversation === null, mark);
    await s.next((m) => m.type === "conversation_list" && !m.items.some((c: any) => c.id === firstId), mark);
    expect((await api("GET", `/api/conversations/${firstId}/export`, cookie)).status).toBe(404);
    s.ws.close();
  });

  it("refuses state-changing API calls without our origin", async () => {
    expect((await api("PATCH", `/api/conversations/${firstId}`, cookie, { title: "x" }, {})).status).toBe(403);
    expect((await api("POST", "/api/admin/users", cookie, { username: "x" }, { origin: "https://evil.example" })).status).toBe(403);
  });

  describe("admin", () => {
    let raviId = 0;

    it("adding a user needs the admin's password again", async () => {
      const body = { username: "ravi", password: RAVI_PASSWORD, role: "user" };
      expect((await api("POST", "/api/admin/users", cookie, body)).status).toBe(400);
      expect((await api("POST", "/api/admin/users", cookie, { ...body, confirmPassword: "not it at all" })).status).toBe(403);
      const res = await api("POST", "/api/admin/users", cookie, { ...body, confirmPassword: PASSWORD });
      expect(res.status).toBe(201);
      raviId = (await res.json()).id;
      expect((await api("POST", "/api/admin/users", cookie, { ...body, confirmPassword: PASSWORD })).status).toBe(409);
    });

    it("a user cannot use the admin API or see another user's conversations", async () => {
      // The admin has a conversation again.
      const s = openSocket(cookie);
      await s.send({ type: "instruction", text: "Write a file named Fourth", mode: "ask" });
      const conv = await s.next((m) => m.type === "conversation" && m.conversation, 0);
      const approval = await s.next((m) => m.type === "approval_request", 0);
      await s.send({ type: "approval", id: approval.id, approved: false });
      await s.next((m) => m.type === "reply", 0);
      s.ws.close();

      const ravi = await loginCookie("ravi", RAVI_PASSWORD);
      expect(await (await api("GET", "/api/me", ravi)).json()).toEqual({ user: "ravi", role: "user", twoFactor: false, recoveryCodesLeft: 0, twoFactorRequired: false, twoFactorMandatory: false });
      expect((await api("GET", "/api/admin/users", ravi)).status).toBe(403);
      expect((await api("PUT", "/api/admin/settings", ravi, { confirmPassword: RAVI_PASSWORD })).status).toBe(403);

      const r = openSocket(ravi);
      expect((await r.next((m) => m.type === "conversation_list", 0)).items).toEqual([]);
      await r.send({ type: "open", id: conv.conversation.id });
      await r.next((m) => m.type === "error" && m.message.includes("does not exist"), 0);
      expect(r.inbox.some((m) => m.type === "user_message")).toBe(false);
      expect((await api("GET", `/api/conversations/${conv.conversation.id}/export`, ravi)).status).toBe(404);
      expect((await api("DELETE", `/api/conversations/${conv.conversation.id}`, ravi)).status).toBe(404);
      expect((await api("PATCH", `/api/conversations/${conv.conversation.id}`, ravi, { title: "mine now" })).status).toBe(404);

      // Disabling ravi closes their tabs and refuses their login.
      const closed = new Promise<number>((res) => r.ws.on("close", res));
      expect((await api("PATCH", `/api/admin/users/${raviId}`, cookie, { disabled: true, confirmPassword: PASSWORD })).status).toBe(200);
      expect(await closed).toBe(4401);
      expect((await login({ username: "ravi", password: RAVI_PASSWORD })).status).toBe(401);
    });

    it("the last active admin cannot be demoted or disabled", async () => {
      const users = await (await api("GET", "/api/admin/users", cookie)).json();
      expect(JSON.stringify(users)).not.toContain("scrypt");
      const me = users.find((u: any) => u.username === "tester");
      expect((await api("PATCH", `/api/admin/users/${me.id}`, cookie, { role: "user", confirmPassword: PASSWORD })).status).toBe(409);
      expect((await api("PATCH", `/api/admin/users/${me.id}`, cookie, { disabled: true, confirmPassword: PASSWORD })).status).toBe(409);
    });

    it("settings stay inside the server's limits and change the models offered", async () => {
      const put = (body: object) => api("PUT", "/api/admin/settings", cookie, { confirmPassword: PASSWORD, ...body });
      expect((await put({ allowedModels: ["small"], defaultModel: "small", retentionDays: 31 })).status).toBe(400);
      expect((await put({ allowedModels: ["small"], defaultModel: "medium", retentionDays: 10 })).status).toBe(400);
      const ok = await put({ allowedModels: ["small"], defaultModel: "small", retentionDays: 10 });
      expect(ok.status).toBe(200);
      expect(await ok.json()).toMatchObject({ retentionDays: 10, maxRetentionDays: 30, models: { allowed: ["small"], default: "small" } });

      const s = openSocket(cookie);
      expect((await s.next((m) => m.type === "hello", 0)).models).toEqual({ allowed: ["small"], default: "small" });
      s.ws.close();
    });
  });

  describe("workspaces and the file browser", () => {
    let meena = "";
    let docsId = 0;
    const files = (cookie: string, id: number, p: string) => api("GET", `/api/workspaces/${id}/files?path=${encodeURIComponent(p)}`, cookie);
    const file = (cookie: string, id: number, p: string) => api("GET", `/api/workspaces/${id}/file?path=${encodeURIComponent(p)}`, cookie);

    beforeAll(async () => {
      fs.mkdirSync(path.join(root, "docs", "deep"), { recursive: true });
      fs.writeFileSync(path.join(root, "docs", "readme.md"), "# Docs\napi_key = sk-live-abcdefghijklmnopqrstuvwxyz123456\n");
      fs.writeFileSync(path.join(root, "docs", ".env"), "SECRET=1");
      fs.writeFileSync(path.join(root, "docs", "image.bin"), Buffer.from([1, 0, 2, 0, 3]));
      fs.mkdirSync(path.join(base, "elsewhere"));
      fs.writeFileSync(path.join(base, "elsewhere", "secret.txt"), "TOP-SECRET-OUTSIDE");
      // A junction inside the workspace that leads out of it.
      fs.symlinkSync(path.join(base, "elsewhere"), path.join(root, "docs", "escape"), "junction");
      const res = await api("POST", "/api/admin/users", cookie, {
        username: "meena",
        password: RAVI_PASSWORD,
        role: "user",
        confirmPassword: PASSWORD,
      });
      expect(res.status).toBe(201);
      meena = await loginCookie("meena", RAVI_PASSWORD);
    });

    it("lists folders and reads text files, hiding protected names and links that lead out", async () => {
      expect((await files("", 1, "")).status).toBe(401);
      const top = await (await files(meena, 1, "")).json();
      expect(top.path).toBe("");
      expect(top.entries.find((e: any) => e.name === "docs")).toMatchObject({ type: "dir", size: null });
      expect(top.entries.find((e: any) => e.name === "First.md")).toMatchObject({ type: "file", size: 16 });

      const docs = await (await files(meena, 1, "docs")).json();
      expect(docs.entries.map((e: any) => e.name)).toEqual(["deep", "image.bin", "readme.md"]); // folders first; no .env, no escape
      expect(docs.hidden).toBe(2);

      const readme = await (await file(meena, 1, "docs/readme.md")).json();
      expect(readme).toMatchObject({ path: "docs/readme.md", kind: "text" });
      expect(readme.redacted).toBeGreaterThan(0);
      expect(readme.text).toContain("# Docs");
      expect(readme.text).not.toContain("sk-live");
      expect(await (await file(meena, 1, "docs/image.bin")).json()).toMatchObject({ kind: "binary", size: 5 });
    });

    it("refuses every way out of the workspace", async () => {
      for (const p of ["docs/.env", "../elsewhere/secret.txt", path.join(base, "elsewhere", "secret.txt"), "docs/escape/secret.txt"]) {
        const res = await file(meena, 1, p);
        expect(res.status, p).toBe(403);
        expect(await res.text()).not.toContain("TOP-SECRET");
      }
      expect((await files(meena, 1, "docs/escape")).status).toBe(403);
      expect((await files(meena, 1, "..")).status).toBe(403);
      expect((await files(meena, 99, "")).status).toBe(404);
      expect((await file(meena, 1, "docs/missing.md")).status).toBe(404);
    });

    it("admins add workspaces only inside the roots, with the password again", async () => {
      const add = (body: object, c = cookie) => api("POST", "/api/admin/workspaces", c, { confirmPassword: PASSWORD, writeExtensions: null, ...body });
      expect((await api("GET", "/api/admin/workspaces", meena)).status).toBe(403);
      expect((await add({ name: "Docs", path: path.join(root, "docs"), mode: "read" }, meena)).status).toBe(403);
      expect((await add({ name: "Docs", path: path.join(root, "docs"), mode: "read", confirmPassword: "nope nope nope" })).status).toBe(403);

      const outside = await add({ name: "Elsewhere", path: path.join(base, "elsewhere"), mode: "write" });
      expect(outside.status).toBe(400);
      expect((await outside.json()).message).toMatch(/outside what this server lets Outpost reach/);
      expect((await add({ name: "Escape", path: path.join(root, "docs", "escape"), mode: "write" })).status).toBe(400); // junction out
      expect((await add({ name: "Missing", path: path.join(root, "nope"), mode: "write" })).status).toBe(400);
      expect((await add({ name: "Relative", path: "docs", mode: "write" })).status).toBe(400);
      expect((await add({ name: "Again", path: root, mode: "write" })).status).toBe(409);
      expect((await add({ name: "Exe", path: path.join(root, "docs"), mode: "write", writeExtensions: [] })).status).toBe(400); // none: read only is the way

      const tabs = openSocket(meena);
      await tabs.next((m) => m.type === "hello", 0);
      const res = await add({ name: "Docs", path: path.join(root, "docs"), mode: "read" });
      expect(res.status).toBe(201);
      const view = await res.json();
      const docs = view.items.find((w: any) => w.name === "Docs");
      docsId = docs.id;
      expect(docs).toMatchObject({ mode: "read", available: true, path: fs.realpathSync(path.join(root, "docs")) });
      expect(view.roots).toEqual([fs.realpathSync(root)]);
      // Open tabs are told, by name only.
      const pushed = await tabs.next((m) => m.type === "workspaces" && m.items.length === 2, 0);
      expect(JSON.stringify(pushed)).not.toContain(base);
      tabs.ws.close();
    });

    it("a read-only workspace offers no tools that write", async () => {
      const s = openSocket(meena);
      await s.next((m) => m.type === "hello", 0);
      const callsBefore = gatewayCalls.length;
      await s.send({ type: "instruction", text: "Write a file named ReadOnly", workspace: docsId, mode: "ask" });
      const conv = await s.next((m) => m.type === "conversation" && m.conversation, 0);
      expect(conv.conversation.workspaceId).toBe(docsId);
      await s.next((m) => m.type === "reply", 0);
      expect(s.inbox.some((m) => m.type === "approval_request")).toBe(false);
      expect(fs.existsSync(path.join(root, "docs", "ReadOnly.md"))).toBe(false);
      const sent = gatewayCalls[callsBefore];
      expect(sent.instructions).toContain("list_directory");
      expect(sent.instructions).not.toMatch(/- (write_file|edit_file|create_directory|move_file|delete_path)\{/);
      s.ws.close();
    });

    it("an archived workspace takes no new instructions, but its conversations stay readable", async () => {
      const s = openSocket(meena);
      const list = await s.next((m) => m.type === "conversation_list" && m.items.length === 1, 0);
      const id = list.items[0].id;

      const res = await api("PATCH", `/api/admin/workspaces/${docsId}`, cookie, { archived: true, confirmPassword: PASSWORD });
      expect(res.status).toBe(200);
      const pushed = await s.next((m) => m.type === "workspaces" && m.items.some((w: any) => w.id === docsId && w.archived), 0);
      expect(pushed.items.find((w: any) => w.id === docsId).available).toBe(false);

      await openConversation(s, id);
      expect(s.inbox.some((m) => m.type === "user_message")).toBe(true);
      await s.send({ type: "instruction", text: "Write a file named Archived", mode: "ask" });
      await s.next((m) => m.type === "error" && m.message.includes("workspace can't be used"), 0);
      await s.send({ type: "new" });
      await s.send({ type: "instruction", text: "Write a file named Archived", workspace: docsId, mode: "ask" });
      await s.next((m) => m.type === "error" && m.message.includes("Pick another one"), 0);
      expect((await files(meena, docsId, "")).status).toBe(409);
      s.ws.close();
    });

    it("admins turn extra MCP servers from mcp.json on per workspace; their read tools are offered", async () => {
      const view = await (await api("GET", "/api/admin/workspaces", cookie)).json();
      const git = view.mcpServers.find((m: any) => m.id === "git");
      expect(git).toMatchObject({ label: "Git (read only)" });
      expect(git.tools).toContain("git_status");
      expect(JSON.stringify(view.mcpServers)).not.toMatch(/mcp\/git|mcp_server_git|GIT_CONFIG|PYTHONUTF8/); // never the command or environment

      const patch = (body: object, c = cookie) => api("PATCH", "/api/admin/workspaces/1", c, { confirmPassword: PASSWORD, ...body });
      expect((await patch({ mcpServers: ["git"] }, meena)).status).toBe(403);
      const unknown = await patch({ mcpServers: ["shell"] });
      expect(unknown.status).toBe(400);
      expect((await unknown.json()).message).toMatch(/Not in the server's mcp.json: shell/);
      const on = await patch({ mcpServers: ["git"] });
      expect(on.status).toBe(200);
      expect((await on.json()).items.find((w: any) => w.id === 1).mcpServers).toEqual(["git"]);

      if (git.installed) {
        const proj = path.join(root, "proj");
        fs.mkdirSync(proj);
        execFileSync("git", ["init", "-q", "-b", "main"], { cwd: proj });
        fs.writeFileSync(path.join(proj, "plan.md"), "plan\n");
        fs.writeFileSync(path.join(proj, ".env"), "SECRET=1\n");

        const s = openSocket(meena);
        await s.next((m) => m.type === "hello", 0);
        const callsBefore = gatewayCalls.length;
        await s.send({ type: "instruction", text: "Git status of proj", workspace: 1, mode: "ask" });
        await s.next((m) => m.type === "reply", 0);
        expect(s.inbox.some((m) => m.type === "approval_request")).toBe(false); // read tools need no approval
        expect(gatewayCalls[callsBefore].instructions).toMatch(/- git_status\{/);
        expect(gatewayCalls[callsBefore].instructions).not.toMatch(/- git_(commit|add|reset|checkout|merge|create_branch)\{/);
        const result = gatewayCalls[callsBefore + 1].input.at(-1).content as string;
        expect(result).toContain("plan.md");
        expect(result).not.toContain(".env");
        expect(result).not.toContain(root);
        s.ws.close();
      }

      expect((await patch({ mcpServers: [] })).status).toBe(200);
      const lines = fs.readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      const changed = lines.filter((l) => l.type === "admin_workspace_updated").at(-1);
      expect(changed).toMatchObject({ before: { mcpServers: ["git"] }, after: { mcpServers: [] } });
    });

    it("admins turn commands on per workspace; commands are judged by the rules, stream output, and can be undone", async () => {
      const py = process.platform === "win32" ? "python" : "python3";
      const patch = (body: object, c = cookie) => api("PATCH", "/api/admin/workspaces/1", c, { confirmPassword: PASSWORD, ...body });
      const view = await (await api("GET", "/api/admin/workspaces", cookie)).json();
      expect(view.commands).toMatchObject({ sandbox: "none", hosts: ["pypi.org", "files.pythonhosted.org"] });
      expect((await patch({ commands: true }, meena)).status).toBe(403);
      const far = await patch({ commands: true, commandHosts: ["evil.example"] });
      expect(far.status).toBe(400);
      expect((await far.json()).message).toMatch(/does not let commands reach evil.example/);
      const on = await patch({ commands: true, commandHosts: ["https://PyPI.org/simple"] });
      expect(on.status).toBe(200);
      expect((await on.json()).items.find((w: any) => w.id === 1)).toMatchObject({ commands: true, commandHosts: ["pypi.org"] });

      fs.writeFileSync(path.join(root, "count.py"), "import time\nfor i in range(3):\n    print('line', i, flush=True)\n    time.sleep(0.2)\nopen('counted.txt', 'w').write('3')\n");
      const s = openSocket(meena);
      await s.next((m) => m.type === "hello", 0);

      // A normal command runs without asking in "Ask for risky only", streams its output, and its change is recorded.
      const callsBefore = gatewayCalls.length;
      await s.send({ type: "instruction", text: `Run ${py} count.py`, workspace: 1, mode: "risky" });
      const reply = await s.next((m) => m.type === "reply", 0);
      expect(reply.status).toBe("finished");
      expect(gatewayCalls[callsBefore].instructions).toMatch(/- run_command\{/);
      expect(gatewayCalls[callsBefore].instructions).toMatch(/- check_environment\{/);
      expect(s.inbox.some((m) => m.type === "approval_request")).toBe(false);
      expect(s.inbox.filter((m) => m.type === "output").map((m) => m.text).join("")).toContain("line 2");
      const ok = s.inbox.find((m) => m.type === "step" && m.step.kind === "tool_ok" && m.step.tool === "run_command");
      expect(ok.step.text).toContain("Exit code: 0");
      const change = s.inbox.find((m) => m.type === "change");
      expect(change.change.files.map((f: any) => f.path)).toEqual(["counted.txt"]);
      expect(fs.readFileSync(path.join(root, "counted.txt"), "utf8")).toBe("3");
      // The reply carries the agent's own record of the run, and progress was shown while it ran.
      expect(reply.proof).toMatchObject({ command: `${py} count.py`, exitCode: 0, verified: true });
      expect(reply.proof.tail).toContain("line 2");
      expect(s.inbox.find((m) => m.type === "progress").progress).toMatchObject({ step: 1, maxSteps: 25, tokens: 110, maxMinutes: 20 });

      // Inline code is risky: it asks. A blocked command never gets that far.
      const s2 = openSocket(meena);
      await s2.next((m) => m.type === "hello", 0);
      await s2.send({ type: "instruction", text: `Run ${py} -c print(1)`, workspace: 1, mode: "risky" });
      const ask = await s2.next((m) => m.type === "approval_request", 0);
      expect(ask.preview).toMatchObject({ action: "Run command", target: `${py} -c "print(1)"` });
      await s2.send({ type: "approval", id: ask.id, approved: false });
      await s2.next((m) => m.type === "reply", 0);
      await s2.send({ type: "new" });
      const sudoMark = s2.inbox.length;
      await s2.send({ type: "instruction", text: "Run sudo ls", workspace: 1, mode: "risky" });
      await s2.next((m) => m.type === "reply", sudoMark);
      expect(s2.inbox.filter((m) => m.type === "approval_request")).toHaveLength(1);
      expect(s2.inbox.filter((m) => m.type === "step" && m.step.kind === "blocked").at(-1)?.step.text).toMatch(/sudo is never allowed/);

      // Live output is not saved: reopening shows the result line only.
      const convId = s.inbox.find((m) => m.type === "conversation" && m.conversation).conversation.id;
      const mark = s2.inbox.length;
      await openConversation(s2, convId);
      await s2.next((m) => m.type === "step" && m.step.kind === "tool_ok" && m.step.tool === "run_command", mark);
      expect(s2.inbox.slice(mark).some((m) => m.type === "output")).toBe(false);
      s.ws.close();
      s2.ws.close();

      // Off again: the tools are no longer offered.
      expect((await patch({ commands: false })).status).toBe(200);
      const s3 = openSocket(meena);
      await s3.next((m) => m.type === "hello", 0);
      const before3 = gatewayCalls.length;
      await s3.send({ type: "instruction", text: "Write a file named NoCommands", workspace: 1, mode: "risky" });
      await s3.next((m) => m.type === "reply", 0);
      expect(gatewayCalls[before3].instructions).not.toMatch(/- run_command\{/);
      s3.ws.close();
    });

    it("a task starts a web app, checks it over its own 127.0.0.1, keeps its changes undoable, and stops it at the end", async () => {
      const py = process.platform === "win32" ? "python" : "python3";
      const patch = (body: object) => api("PATCH", "/api/admin/workspaces/1", cookie, { confirmPassword: PASSWORD, ...body });
      expect((await patch({ commands: true })).status).toBe(200);
      fs.writeFileSync(
        path.join(root, "web.py"),
        [
          "import http.server, sys",
          "class H(http.server.BaseHTTPRequestHandler):",
          "    def do_GET(self):",
          "        open('served.txt', 'a').write('served\\n')",
          "        self.send_response(200); self.end_headers(); self.wfile.write(b'hello from web.py')",
          "port = int(sys.argv[1])",
          "print('listening', flush=True)",
          "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()",
          "",
        ].join("\n"),
      );
      const port = await freePort();
      const s = openSocket(cookie); // the admin, whose passkey signs the approval
      await s.next((m) => m.type === "hello", 0);
      const callsBefore = gatewayCalls.length;
      await s.send({ type: "instruction", text: `Serve web.py on ${port} with ${py}`, workspace: 1, mode: "risky" });
      // Starting a program that keeps running is risky: it asks, even in "Ask for risky only".
      const ask = await s.next((m) => m.type === "approval_request", 0);
      expect(ask.preview).toMatchObject({ action: "Start program", target: `${py} web.py ${port}` });
      expect(gatewayCalls[callsBefore].instructions).toMatch(/- start_process\{/);
      expect(gatewayCalls[callsBefore].instructions).toMatch(/- http_check\{port: int/);
      await approve(s, ask);

      const reply = await s.next((m) => m.type === "reply", 0);
      expect(reply.status).toBe("finished");
      expect(reply.proof).toMatchObject({ command: `GET http://127.0.0.1:${port}/`, http: 200, exitCode: 0, verified: true });
      expect(reply.text).toMatch(/\(Outpost stopped process 1, .*web\.py.*: programs started by a task stop when it ends\.\)$/);
      const steps = s.inbox.filter((m) => m.type === "step").map((m) => m.step);
      expect(steps.find((st) => st.tool === "http_check" && st.kind === "tool_ok").text).toContain("hello from web.py");
      expect(steps.some((st) => st.kind === "note" && /Stopped process 1 \(.*web\.py.*\): the task ended/.test(st.text))).toBe(true);
      // What the program wrote while it ran is recorded as a change of its own, before the reply.
      const replyAt = s.inbox.indexOf(reply);
      const change = s.inbox.slice(0, replyAt).find((m) => m.type === "change" && m.change.files.some((f: any) => f.path === "served.txt"));
      expect(change.change.tool).toBe("start_process");
      // Stopped: nothing answers on the port any more.
      const stillUp = await new Promise<boolean>((resolve) => {
        const c = net.connect(port, "127.0.0.1");
        c.on("connect", () => (c.destroy(), resolve(true)));
        c.on("error", () => resolve(false));
      });
      expect(stillUp).toBe(false);

      // And it can be undone like any change.
      await s.send({ type: "undo", id: change.change.id });
      expect((await s.next((m) => m.type === "change_undone", replyAt)).id).toBe(change.change.id);
      expect(fs.existsSync(path.join(root, "served.txt"))).toBe(false);
      s.ws.close();
      fs.rmSync(path.join(root, "web.py"));
      expect((await patch({ commands: false })).status).toBe(200);
    });

    it("admins set task limits per workspace, within the agent's caps; a task stops at them", async () => {
      const patch = (body: object, c = cookie) => api("PATCH", "/api/admin/workspaces/1", c, { confirmPassword: PASSWORD, ...body });
      const view = await (await api("GET", "/api/admin/workspaces", cookie)).json();
      expect(view.taskLimits).toEqual({ defaults: { steps: 25, tokens: 400_000, minutes: 20 }, caps: { steps: 100, tokens: 2_000_000, minutes: 120 } });
      expect(view.items.find((w: any) => w.id === 1).taskLimits).toBeNull();
      expect((await patch({ taskLimits: { steps: 3, tokens: 100_000, minutes: 5 } }, meena)).status).toBe(403);
      const tooMany = await patch({ taskLimits: { steps: 500, tokens: 100_000, minutes: 5 } });
      expect(tooMany.status).toBe(400);
      expect((await tooMany.json()).message).toMatch(/at most 100 steps/);
      expect((await patch({ taskLimits: { steps: 3, tokens: 100_000, minutes: 5 } })).status).toBe(200);

      const s = openSocket(meena);
      await s.next((m) => m.type === "hello", 0);
      await s.send({ type: "instruction", text: "Keep listing", workspace: 1, mode: "ask" });
      const reply = await s.next((m) => m.type === "reply", 0);
      expect(reply).toMatchObject({ status: "stopped" });
      expect(reply.text).toMatch(/Stopped after 3 steps/);
      expect(reply.proof).toBeUndefined();
      const progress = s.inbox.filter((m) => m.type === "progress").map((m) => m.progress);
      expect(progress.map((p) => p.step)).toEqual([1, 2, 3]);
      expect(progress.at(-1)).toMatchObject({ maxSteps: 3, maxTokens: 100_000, maxMinutes: 5, tokens: 330 });
      s.ws.close();

      expect((await patch({ taskLimits: null })).status).toBe(200);
      const after = await (await api("GET", "/api/admin/workspaces", cookie)).json();
      expect(after.items.find((w: any) => w.id === 1).taskLimits).toBeNull();
    });

    it("admins see the access and rules; tightening needs the password, loosening the passkey too, checked on the agent", async () => {
      const listed = await (await api("GET", "/api/admin/rules", cookie)).json();
      expect(listed.access.scope.length).toBeGreaterThan(0);
      expect(listed.access.floor.length).toBeGreaterThan(0);
      expect(listed.rules.some((r: any) => r.effect === "allow" && r.kind === "host" && r.pattern === "pypi.org")).toBe(true);
      expect((await api("GET", "/api/admin/rules", meena)).status).toBe(403);

      const change = (body: object, c = cookie) => api("POST", "/api/admin/rules", c, { confirmPassword: PASSWORD, ...body });
      const deny = { op: "add", rule: { effect: "deny", kind: "command", pattern: "shutdown *" } };
      expect((await change({ change: deny, confirmPassword: "nope nope nope" })).status).toBe(403);
      expect(await (await api("POST", "/api/admin/rules/challenge", cookie, { change: deny })).json()).toEqual({ required: false });
      expect((await change({ change: deny })).status).toBe(200);

      // An allow rule: refused without the passkey, and with a signature made for another change.
      const allow = { op: "add", rule: { effect: "allow", kind: "command", pattern: "systemctl restart nginx" } };
      const unsigned = await change({ change: allow });
      expect(unsigned.status).toBe(403);
      expect((await unsigned.json()).message).toMatch(/passkey/);
      const ch = await (await api("POST", "/api/admin/rules/challenge", cookie, { change: allow })).json();
      expect(ch).toMatchObject({ required: true, challenge: expect.any(String), credentials: [passkey.id] });
      const other = { op: "add", rule: { effect: "allow", kind: "command", pattern: "rm *" } };
      expect((await change({ change: other, challenge: ch.challenge, assertion: passkey.sign(ch.challenge, { origin }) })).status).toBe(403);
      const ch2 = await (await api("POST", "/api/admin/rules/challenge", cookie, { change: allow })).json();
      const ok = await change({ change: allow, challenge: ch2.challenge, assertion: passkey.sign(ch2.challenge, { origin }) });
      expect(ok.status).toBe(200);
      const after = (await ok.json()).rules as any[];
      expect(after.find((r) => r.pattern === "systemctl restart nginx")).toMatchObject({ effect: "allow", signed: true, createdBy: "tester" });

      // Removing the deny rule loosens too; removing the allow rule doesn't.
      const denyId = after.find((r) => r.pattern === "shutdown *").id;
      expect((await change({ change: { op: "remove", id: denyId } })).status).toBe(403);
      const allowId = after.find((r) => r.pattern === "systemctl restart nginx").id;
      expect((await change({ change: { op: "remove", id: allowId } })).status).toBe(200);
      expect(fs.readFileSync(agentAudit, "utf8")).toMatch(/rule_added[\s\S]*rule_removed/);
    });

    it("admins see every tool, in plain words, and which workspaces offer it", async () => {
      expect((await api("GET", "/api/admin/tools", meena)).status).toBe(403);
      const patch = (body: object) => api("PATCH", "/api/admin/workspaces/1", cookie, { confirmPassword: PASSWORD, ...body });
      expect((await patch({ mcpServers: ["git"] })).status).toBe(200);

      const res = await api("GET", "/api/admin/tools", cookie);
      expect(res.status).toBe(200);
      const cat = await res.json();
      const tool = (name: string) => cat.tools.find((t: any) => t.name === name);
      expect(cat.sources.map((s: any) => s.id)).toEqual(["files", "commands", "git"]);
      expect(cat.workspaces.find((w: any) => w.id === 1)).toMatchObject({ mode: "write", available: true });

      expect(tool("write_file")).toMatchObject({ title: "Write a file", source: "files", kind: "change", risk: "normal", offeredIn: [1] });
      expect(tool("delete_path").risk).toBe("risky");
      expect(tool("write_file").size).toBeGreaterThan(100);
      expect(tool("read_text_file")).toMatchObject({ kind: "read", risk: "safe" });
      // Delete is offered exactly where an instruction would get it: write workspaces with undo.
      const ws1 = cat.workspaces.find((w: any) => w.id === 1);
      expect(tool("delete_path")).toMatchObject({ kind: "delete", offeredIn: ws1.undo ? [1] : [] });
      const git = tool("git_status");
      expect(git).toMatchObject({ source: "git", kind: "read", title: "Status" });
      const gitInstalled = cat.sources.find((s: any) => s.id === "git").installed;
      expect(git.offeredIn).toEqual(gitInstalled ? [1] : []);
      // Never a server path or a program's command.
      expect(JSON.stringify(cat)).not.toContain(root);
      expect(JSON.stringify(cat)).not.toMatch(/mcp\/git|mcp_server_git|GIT_CONFIG|PYTHONUTF8/);

      expect((await patch({ mcpServers: [] })).status).toBe(200);
      const after = await (await api("GET", "/api/admin/tools", cookie)).json();
      expect(after.tools.find((t: any) => t.name === "git_status").offeredIn).toEqual([]);
    });
  });

  describe("two-factor sign-in", () => {
    const ASHA_PASSWORD = "asha's long password";
    let asha = "";
    let secret = "";
    let lastStep = 0;
    /**
     * A code the server hasn't seen yet. Each code works once and the server accepts one step of drift,
     * so there are about two per 30 seconds; the tests use recovery codes for the rest.
     */
    const nextCode = () => {
      lastStep = Math.max(lastStep + 1, stepOf(Date.now()));
      if (lastStep > stepOf(Date.now()) + 1) throw new Error("ran out of codes in this time step");
      return codeAt(secret, lastStep);
    };
    const cookieOf = (res: Response) => (res.headers.get("set-cookie") ?? "").split(";")[0]!;

    beforeAll(async () => {
      const res = await api("POST", "/api/admin/users", cookie, { username: "asha", password: ASHA_PASSWORD, role: "admin", confirmPassword: PASSWORD });
      expect(res.status).toBe(201);
      asha = await loginCookie("asha", ASHA_PASSWORD);
    });

    it("is turned on with the password, then the first code; recovery codes are shown once", async () => {
      expect((await api("GET", "/api/me", asha).then((r) => r.json())).twoFactor).toBe(false);
      expect((await api("POST", "/api/account/two-factor/start", asha, { confirmPassword: "not the password" })).status).toBe(403);
      const started = await api("POST", "/api/account/two-factor/start", asha, { confirmPassword: ASHA_PASSWORD });
      expect(started.status).toBe(200);
      ({ secret } = await started.json());
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
      // Not on until a code proves the app has the key.
      expect((await api("GET", "/api/me", asha).then((r) => r.json())).twoFactor).toBe(false);

      const ashaElsewhere = await loginCookie("asha", ASHA_PASSWORD);
      const other = openSocket(ashaElsewhere);
      await other.next((m) => m.type === "hello", 0);
      const closed = new Promise<number>((r) => other.ws.on("close", (code) => r(code)));

      expect((await api("POST", "/api/account/two-factor/finish", asha, { code: "12345" })).status).toBe(400);
      const finished = await api("POST", "/api/account/two-factor/finish", asha, { code: nextCode() });
      expect(finished.status).toBe(200);
      const { recoveryCodes } = await finished.json();
      expect(recoveryCodes).toHaveLength(10);
      expect(await api("GET", "/api/me", asha).then((r) => r.json())).toMatchObject({ twoFactor: true, recoveryCodesLeft: 10 });
      // Sessions signed in without the code end; this one stays.
      expect((await api("GET", "/api/me", ashaElsewhere)).status).toBe(401);
      expect(await closed).toBe(4401);
      (globalThis as any).ashaRecovery = recoveryCodes;
    });

    it("sign-in asks for the code after the right password, and takes each code once", async () => {
      const step1 = await login({ username: "asha", password: ASHA_PASSWORD });
      expect(step1.status).toBe(200);
      expect(await step1.json()).toEqual({ codeRequired: true });
      expect(step1.headers.get("set-cookie")).toBeNull(); // no session yet

      const code = nextCode();
      const ok = await login({ username: "asha", password: ASHA_PASSWORD, code });
      expect(ok.status).toBe(200);
      asha = cookieOf(ok);
      expect((await login({ username: "asha", password: ASHA_PASSWORD, code })).status).toBe(401); // replay

      const recovery = (globalThis as any).ashaRecovery[0];
      const viaRecovery = await login({ username: "asha", password: ASHA_PASSWORD, code: recovery });
      expect(viaRecovery.status).toBe(200);
      expect(await api("GET", "/api/me", cookieOf(viaRecovery)).then((r) => r.json())).toMatchObject({ recoveryCodesLeft: 9 });
    });

    it("admin changes need the code too", async () => {
      const body = { allowedModels: ["small", "medium"], defaultModel: "small", retentionDays: 30, confirmPassword: ASHA_PASSWORD };
      const noCode = await api("PUT", "/api/admin/settings", asha, body);
      expect(noCode.status).toBe(403);
      expect((await noCode.json()).message).toMatch(/authenticator code/);
      const recovery = (globalThis as any).ashaRecovery[1];
      expect((await api("PUT", "/api/admin/settings", asha, { ...body, confirmCode: recovery })).status).toBe(200);
      expect((await api("PUT", "/api/admin/settings", asha, { ...body, confirmCode: recovery })).status).toBe(403); // used up
      // Successful sign-ins clear the attempt counter, so later tests aren't limited.
      await loginCookie("tester", PASSWORD);
    });

    it("another admin can reset it; the user can sign in with the password and set it up again", async () => {
      const users = await (await api("GET", "/api/admin/users", cookie)).json();
      const target = users.find((u: any) => u.username === "asha");
      expect(target.twoFactor).toBe(true);
      const res = await api("PATCH", `/api/admin/users/${target.id}`, cookie, { resetTwoFactor: true, confirmPassword: PASSWORD });
      expect(res.status).toBe(200);
      expect((await res.json()).twoFactor).toBe(false);
      expect((await api("GET", "/api/me", asha)).status).toBe(401); // their sessions ended
      asha = await loginCookie("asha", ASHA_PASSWORD);
      expect((await api("GET", "/api/me", asha).then((r) => r.json())).twoFactor).toBe(false);
    });

    it("turning it off needs the password and a code", async () => {
      ({ secret } = await (await api("POST", "/api/account/two-factor/start", asha, { confirmPassword: ASHA_PASSWORD })).json());
      lastStep = 0;
      expect((await api("POST", "/api/account/two-factor/finish", asha, { code: nextCode() })).status).toBe(200);
      expect((await api("POST", "/api/account/two-factor/disable", asha, { confirmPassword: ASHA_PASSWORD })).status).toBe(403);
      expect((await api("POST", "/api/account/two-factor/disable", asha, { confirmPassword: ASHA_PASSWORD, confirmCode: nextCode() })).status).toBe(200);
      expect((await api("GET", "/api/me", asha).then((r) => r.json())).twoFactor).toBe(false);
      await loginCookie("tester", PASSWORD); // clears this IP's failure count
    });
  });

  it("logout closes the socket and ends the session", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "hello", 0);
    const closed = new Promise<number>((r) => s.ws.on("close", (code) => r(code)));
    await fetch(`${origin}/api/logout`, { method: "POST", headers: { origin, cookie } });
    expect(await closed).toBe(4401);
    expect(await refusedStatus(cookie)).toBe(401);
  });

  it("sent the gateway nothing but the conversation", () => {
    const first = gatewayCalls[0];
    expect(Object.keys(first).sort()).toEqual(["input", "instructions", "job", "model", "output_schema"]);
    // No local paths, except the working folder's own, named once in the instructions so commands never guess it.
    const real = fs.realpathSync.native(root);
    for (const c of gatewayCalls) expect(c.instructions.split(real).length - 1).toBeLessThanOrEqual(2);
    const rest = JSON.stringify(gatewayCalls.map((c) => ({ ...c, instructions: c.instructions.split(real).join("<working folder>") })));
    for (const p of new Set([root, real, path.dirname(root), path.dirname(real)])) expect(rest).not.toContain(p.length > 3 ? p : "\0");
  });

  it("wrote the audit logs: who asked and approved on the gateway, what ran on the agent", () => {
    const read = (f: string) => fs.readFileSync(f, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const onAgent = read(agentAudit);
    const agentTypes = onAgent.map((l) => l.type);
    for (const t of ["link_connected", "instruction", "approval_requested", "approval_answered", "auto_approved", "change_recorded", "change_undone", "file_viewed", "reply", "agent_event"]) {
      expect(agentTypes).toContain(t);
    }
    expect(JSON.stringify(onAgent)).not.toContain(PASSWORD);
    const lines = read(audit);
    const types = lines.map((l) => l.type);
    for (const t of [
      "login_failed",
      "login",
      "conversation_created",
      "instruction",
      "approval_requested",
      "approval_answered",
      "reply",
      "model_changed",
      "admin_workspace_created",
      "agent_connected",
      "change_undone",
      "admin_workspace_updated",
      "file_viewed",
      "conversation_deleted",
      "admin_confirm_failed",
      "admin_user_created",
      "admin_user_updated",
      "admin_settings_updated",
      "two_factor_enabled",
      "two_factor_disabled",
      "recovery_code_used",
      "logout",
    ]) {
      expect(types).toContain(t);
    }
    expect(lines.find((l) => l.type === "approval_answered").outcome).toBe("approved");
    expect(lines.find((l) => l.type === "admin_user_updated")).toMatchObject({ target: "ravi", before: { disabled: false }, after: { disabled: true } });
    const text = JSON.stringify(lines);
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain(RAVI_PASSWORD);
    expect(text).not.toContain("scrypt$");
    expect(text).not.toContain((globalThis as any).ashaRecovery[2]); // recovery codes never logged
  });

  it("the AI key stays on the gateway: it made every AI call, the agent never had the key", () => {
    expect(agentEnv.AI_GATEWAY_KEY).toBeUndefined();
    expect(gatewayCalls.length).toBeGreaterThan(5);
    expect(new Set(gatewayAuth)).toEqual(new Set(["Bearer air_test"]));
    const read = (f: string) => fs.readFileSync(f, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    // Each call audited on the gateway, for a task and a user, with tokens and never the content.
    const calls = read(audit).filter((l) => l.type === "ai_call");
    expect(calls.length).toBe(gatewayCalls.length);
    expect(calls[0]).toMatchObject({ task: expect.any(String), user: expect.any(String), model: expect.any(String), input: expect.any(Number), output: expect.any(Number) });
    expect(JSON.stringify(calls)).not.toContain("TOOL RESULT");
    expect(fs.readFileSync(agentAudit, "utf8")).not.toContain("air_test");
  });
});
