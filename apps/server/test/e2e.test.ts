/**
 * Starts the real compiled server (dist/) against a fake gateway on localhost
 * and drives it like the browser does: login, WebSocket, instruction, approval.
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

let base: string;
let root: string;
let audit: string;
let gateway: http.Server;
let server: ChildProcess;
let origin: string;
let gatewayCalls: any[] = [];

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

/** Fake /v1/respond: first asks for write_file E2E.md (through the MCP bridge), then finishes once a tool result came back. */
function startFakeGateway(port: number) {
  return new Promise<http.Server>((resolve) => {
    const srv = http.createServer((req, res) => {
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      if (req.url === "/health") return json(200, { ok: true, app_enabled: true, models: ["small"], account: { usable: true } });
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const parsed = JSON.parse(body);
        gatewayCalls.push(parsed);
        const last = parsed.input.at(-1).content as string;
        const reply = last.startsWith("TOOL RESULT")
          ? { action: "finish", tool: "", arguments: "{}", message: "Done." }
          : { action: "call_tool", tool: "write_file", arguments: JSON.stringify({ path: "E2E.md", content: "hello from e2e" }), message: "Creating it." };
        json(200, { id: "x", model: "small", output_text: JSON.stringify(reply), output_json: reply });
      });
    });
    srv.listen(port, "127.0.0.1", () => resolve(srv));
  });
}

beforeAll(async () => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-e2e-"));
  root = path.join(base, "sandbox");
  audit = path.join(base, "logs", "audit.jsonl");
  fs.mkdirSync(root);
  const [gwPort, port] = [await freePort(), await freePort()];
  gateway = await startFakeGateway(gwPort);
  origin = `http://localhost:${port}`;

  server = spawn(process.execPath, ["dist/main.js"], {
    cwd: serverDir,
    env: {
      PATH: process.env.PATH,
      SYSTEMROOT: process.env.SYSTEMROOT,
      OUTPOST_ENV_FILE: path.join(base, "no.env"),
      AI_GATEWAY_URL: `http://127.0.0.1:${gwPort}`,
      AI_GATEWAY_KEY: "air_test",
      OUTPOST_ALLOWED_ROOT: root,
      OUTPOST_AUDIT_LOG: audit,
      OUTPOST_USERNAME: "tester",
      OUTPOST_PASSWORD_HASH: await hashPassword(PASSWORD),
      OUTPOST_PORT: String(port),
      OUTPOST_WEB_DIR: path.join(base, "no-web"),
      OUTPOST_WS_HEARTBEAT_MS: "300",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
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
}, 30_000);

afterAll(async () => {
  server?.kill();
  await new Promise((r) => gateway?.close(r));
  await new Promise((r) => setTimeout(r, 300));
  fs.rmSync(base, { recursive: true, force: true });
});

const login = (body: unknown, headers: Record<string, string> = { origin }) =>
  fetch(`${origin}/api/login`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

function openSocket(cookie: string | null, wsOrigin = origin) {
  const ws = new WebSocket(`${origin.replace("http", "ws")}/ws`, {
    headers: { origin: wsOrigin, ...(cookie ? { cookie } : {}) },
  });
  const inbox: any[] = [];
  const waiters: Array<{ match: (m: any) => boolean; resolve: (m: any) => void }> = [];
  ws.on("message", (d) => {
    const m = JSON.parse(d.toString());
    inbox.push(m);
    for (const w of [...waiters]) if (w.match(m)) {
      waiters.splice(waiters.indexOf(w), 1);
      w.resolve(m);
    }
  });
  const next = (match: (m: any) => boolean, ms = 10_000) =>
    new Promise<any>((resolve, reject) => {
      const found = inbox.find(match);
      if (found) return resolve(found);
      waiters.push({ match, resolve });
      setTimeout(() => reject(new Error(`timed out; got ${JSON.stringify(inbox.map((m) => m.type))}`)), ms);
    });
  return { ws, inbox, next };
}

const refusedStatus = (cookie: string | null, wsOrigin = origin) =>
  new Promise<number>((resolve) => {
    const { ws } = openSocket(cookie, wsOrigin);
    ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
    ws.on("open", () => resolve(101));
    ws.on("error", () => undefined);
  });

describe("Outpost server end to end", () => {
  let cookie = "";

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

  it("logs in with an httpOnly, SameSite=Strict cookie", async () => {
    const res = await login({ username: "tester", password: PASSWORD });
    expect(res.status).toBe(200);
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
    await s.next((m) => m.type === "hello");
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
    await s.next((m) => m.type === "hello");
    // Stop the automatic pong reply, as a frozen or vanished browser would.
    (s.ws as any).pong = () => undefined;
    const code = await new Promise<number>((r) => s.ws.on("close", r));
    expect(code).toBe(1006);
  });

  it("runs an instruction with an approval, and creates the folder", async () => {
    const s = openSocket(cookie);
    const hello = await s.next((m) => m.type === "hello");
    expect(hello.user).toBe("tester");
    expect(hello.root).toBe("sandbox");

    s.ws.send(JSON.stringify({ type: "instruction", text: "Write hello to E2E.md" }));
    const approval = await s.next((m) => m.type === "approval_request");
    expect(approval.preview).toMatchObject({ action: "Create file", target: "E2E.md", detail: "hello from e2e" });
    expect(fs.existsSync(path.join(root, "E2E.md"))).toBe(false); // nothing before approval

    // A reload (new socket) gets the conversation replayed, including the open approval.
    const reloaded = openSocket(cookie);
    const replayed = await reloaded.next((m) => m.type === "approval_request");
    expect(replayed.id).toBe(approval.id);
    expect(reloaded.inbox.some((m) => m.type === "user_message")).toBe(true);
    reloaded.ws.close();

    s.ws.send(JSON.stringify({ type: "approval", id: approval.id, approved: true }));
    const reply = await s.next((m) => m.type === "reply");
    expect(reply).toMatchObject({ status: "finished", text: "Done." });
    expect(fs.readFileSync(path.join(root, "E2E.md"), "utf8")).toBe("hello from e2e");

    // The approval was single-use.
    s.ws.send(JSON.stringify({ type: "approval", id: approval.id, approved: true }));
    const err = await s.next((m) => m.type === "error" && m.message.includes("no longer open"));
    expect(err).toBeTruthy();

    // Malformed messages are refused, not crashed on.
    s.ws.send("not json");
    s.ws.send(JSON.stringify({ type: "instruction", text: "" }));
    await s.next((m) => m.type === "error" && m.message === "Message not understood.");

    // Logout closes the socket.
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
    for (const t of ["login_failed", "login", "instruction", "approval_requested", "approval_answered", "reply", "logout"]) {
      expect(types).toContain(t);
    }
    expect(lines.find((l) => l.type === "approval_answered").outcome).toBe("approved");
    expect(JSON.stringify(lines)).not.toContain(PASSWORD);
  });
});
