/**
 * Starts the real compiled server (dist/) against a fake gateway on localhost
 * and drives it like the browser does: login, WebSocket, saved conversations,
 * approvals, models, the admin API, and a restart in the middle.
 * Run `pnpm build` first (the test script does).
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { hashPassword } from "../src/auth/password.js";

const serverDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PASSWORD = "test password for e2e";
const RAVI_PASSWORD = "ravi's own password";

let base: string;
let root: string;
let audit: string;
let gateway: http.Server;
let server: ChildProcess;
let origin: string;
let serverEnv: NodeJS.ProcessEnv;
const gatewayCalls: any[] = [];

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
        const last = parsed.input.at(-1).content as string;
        const instruction = parsed.input.filter((m: any) => m.role === "user" && !m.content.startsWith("TOOL")).at(-1).content as string;
        const name = /named (\w+)/.exec(instruction)?.[1] ?? "E2E";
        const reply = last.startsWith("TOOL RESULT")
          ? { action: "finish", tool: "", arguments: "{}", message: "Done." }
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

async function startServer() {
  server = spawn(process.execPath, ["dist/main.js"], { cwd: serverDir, env: serverEnv, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  await new Promise<void>((resolve, reject) => {
    const onData = (d: Buffer) => {
      log += d.toString();
      if (log.includes("Open http://")) resolve();
    };
    server.stdout!.on("data", onData);
    server.stderr!.on("data", onData);
    server.on("exit", (code) => reject(new Error(`server exited ${code}:\n${log}`)));
    setTimeout(() => reject(new Error(`server did not start:\n${log}`)), 20_000);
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
  fs.mkdirSync(root);
  const [gwPort, port] = [await freePort(), await freePort()];
  gateway = await startFakeGateway(gwPort);
  origin = `http://localhost:${port}`;
  serverEnv = {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    AI_GATEWAY_URL: `http://127.0.0.1:${gwPort}`,
    AI_GATEWAY_KEY: "air_test",
    OUTPOST_ALLOWED_ROOT: root,
    OUTPOST_AUDIT_LOG: audit,
    // Always a temp database: never the repo's data/outpost.db.
    OUTPOST_DB: path.join(base, "data", "outpost.db"),
    OUTPOST_USERNAME: "tester",
    OUTPOST_PASSWORD_HASH: await hashPassword(PASSWORD),
    OUTPOST_PORT: String(port),
    OUTPOST_WEB_DIR: path.join(base, "no-web"),
    OUTPOST_WS_HEARTBEAT_MS: "300",
  };
  await startServer();
}, 30_000);

afterAll(async () => {
  server?.kill();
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
    expect(hello).toMatchObject({ user: "tester", role: "admin", root: "sandbox" });
    // The key may use small and medium (from /health); the admin allowed everything.
    expect(hello.models).toEqual({ allowed: ["small", "medium"], default: "small" });
    expect((await s.next((m) => m.type === "conversation_list", 0)).items).toEqual([]);
    s.ws.close();
  });

  it("starts a saved conversation with the first instruction, with an approval", async () => {
    const s = openSocket(cookie);
    await s.next((m) => m.type === "conversation_list", 0);

    await s.send({ type: "instruction", text: "Write a file named First", model: "small" });
    const conv = await s.next((m) => m.type === "conversation" && m.conversation, 0);
    firstId = conv.conversation.id;
    expect(conv.conversation.model).toBe("small");
    const approval = await s.next((m) => m.type === "approval_request", 0);
    expect(approval.preview).toMatchObject({ action: "Create file", target: "First.md", detail: "hello from First" });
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

    await s.send({ type: "approval", id: approval.id, approved: true });
    const reply = await s.next((m) => m.type === "reply", 0);
    expect(reply).toMatchObject({ status: "finished", text: "Done.", usage: { input: 200, output: 20, cached: 80 } });
    expect(fs.readFileSync(path.join(root, "First.md"), "utf8")).toBe("hello from First");

    // Tokens are added up on the conversation.
    const after = await s.next((m) => m.type === "conversation_list" && m.items[0]?.tokens.input === 200 && !m.items[0].busy, 0);
    expect(after.items[0].tokens).toEqual({ input: 200, output: 20, cached: 80 });

    // The approval was single-use.
    await s.send({ type: "approval", id: approval.id, approved: true });
    await s.next((m) => m.type === "error" && m.message.includes("no longer open"), 0);

    // Malformed messages are refused, not crashed on.
    await s.send("not json");
    await s.send({ type: "instruction", text: "" });
    await s.send({ type: "open", id: "not-a-uuid" });
    await s.next((m) => m.type === "error" && m.message === "Message not understood.", 0);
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
    await s.send({ type: "instruction", text: "Write a file named Second" });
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
    await s.send({ type: "instruction", text: "Write a file named Third" });
    const approval = await s.next((m) => m.type === "approval_request", mark);

    const closed = new Promise((r) => s.ws.once("close", r));
    await stopServer();
    await closed;
    await startServer();

    cookie = await loginCookie("tester", PASSWORD); // sessions are in memory: log in again
    const t = openSocket(cookie);
    const list = await t.next((m) => m.type === "conversation_list", 0);
    expect(list.items.map((c: any) => c.id)).toEqual([firstId]);
    expect(list.items[0].tokens.input).toBeGreaterThanOrEqual(400);

    await t.send({ type: "open", id: firstId });
    const busy = await t.next((m) => m.type === "busy", 0);
    expect(busy.busy).toBe(false);
    console.log("DEBUG", JSON.stringify(t.inbox.map((m) => [m.type, m.text ?? m.id ?? ""])));
    expect(t.inbox.filter((m) => m.type === "user_message")).toHaveLength(3);
    expect(t.inbox.find((m) => m.type === "approval_closed" && m.id === approval.id)?.outcome).toBe("expired");
    expect(t.inbox.filter((m) => m.type === "reply").at(-1)).toMatchObject({ status: "stopped", text: expect.stringMatching(/restarted/) });

    await t.send({ type: "approval", id: approval.id, approved: true });
    await t.next((m) => m.type === "error" && m.message.includes("no longer open"), 0);
    expect(fs.existsSync(path.join(root, "Third.md"))).toBe(false);
    t.ws.close();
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
    await s.next((m) => m.type === "conversation_list" && m.items.length === 0, mark);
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
      await s.send({ type: "instruction", text: "Write a file named Fourth" });
      const conv = await s.next((m) => m.type === "conversation" && m.conversation, 0);
      const approval = await s.next((m) => m.type === "approval_request", 0);
      await s.send({ type: "approval", id: approval.id, approved: false });
      await s.next((m) => m.type === "reply", 0);
      s.ws.close();

      const ravi = await loginCookie("ravi", RAVI_PASSWORD);
      expect(await (await api("GET", "/api/me", ravi)).json()).toEqual({ user: "ravi", role: "user" });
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
    expect(JSON.stringify(gatewayCalls)).not.toContain(root); // no local paths
  });

  it("wrote the audit log", () => {
    const lines = fs.readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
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
      "conversation_deleted",
      "admin_confirm_failed",
      "admin_user_created",
      "admin_user_updated",
      "admin_settings_updated",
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
  });
});
