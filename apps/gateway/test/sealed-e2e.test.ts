/**
 * The sealed link end to end: the real compiled gateway (OUTPOST_AGENT_LINK=sealed) and agent
 * as two processes, with an HTTPS reverse proxy between them that ends TLS with its own,
 * unrelated certificate (as nginx with Let's Encrypt would) and passes the WebSocket on in
 * plain text. The tests read everything that proxy sees.
 *
 * Shown: enrolment and the link work through it; the one-time code and the link's messages
 * are never readable there; a dropped connection comes back; a revoked agent is cut off and
 * can't get back in. Run `pnpm build` first (the test script does).
 */
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashPassword } from "../src/auth/password.js";
import { issue } from "../src/link/x509.js";

const serverDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const agentDir = path.join(serverDir, "..", "agent");
const PASSWORD = "test password for sealed e2e";

let base: string;
let origin: string;
let server: ChildProcess;
let agent: ChildProcess | null = null;
let serverLog = "";
let agentLog = "";
let agentEnv: NodeJS.ProcessEnv;
let proxy: Awaited<ReturnType<typeof startTlsProxy>>;

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

async function until(fn: () => boolean, what: string, ms = 15_000) {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n--- gateway ---\n${serverLog}\n--- agent ---\n${agentLog}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

/** A self-signed "public" certificate for localhost: what the proxy shows the agent. Unrelated to Outpost's CA. */
function proxyCertificate() {
  const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const now = Date.now();
  const caKp = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const issuer = { name: "Test Public CA", key: caKp.privateKey, publicKey: caKp.publicKey };
  const caPem = issue({ subject: "Test Public CA", publicKey: caKp.publicKey, notBefore: new Date(now - 60_000), notAfter: new Date(now + 86_400_000), issuer, kind: "ca" }).pem;
  const cert = issue({
    subject: "localhost",
    publicKey: kp.publicKey,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    issuer,
    kind: "server",
    altNames: ["localhost", "127.0.0.1"],
  }).pem;
  return { key: kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string, cert, caPem };
}

/**
 * An HTTPS reverse proxy for WebSocket upgrades only: ends TLS, forwards the request to the
 * gateway in plain HTTP with X-Forwarded-For, and records every byte it relays. cut() drops
 * every connection, as a network blip would.
 */
function startTlsProxy(target: number, tls: { key: string; cert: string }) {
  const seen: Buffer[] = [];
  const sockets = new Set<net.Socket>();
  const srv = https.createServer(tls, (_req, res) => res.writeHead(404).end());
  srv.on("upgrade", (req, client: net.Socket, head: Buffer) => {
    const upstream = net.connect(target, "127.0.0.1", () => {
      const lines = [`${req.method} ${req.url} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      lines.push(`X-Forwarded-For: ${client.remoteAddress}`);
      const request = lines.join("\r\n") + "\r\n\r\n";
      seen.push(Buffer.from(request));
      upstream.write(request);
      if (head.length) upstream.write(head);
      client.pipe(upstream);
      upstream.pipe(client);
    });
    for (const [s, other] of [
      [client, upstream],
      [upstream, client],
    ] as const) {
      sockets.add(s);
      s.on("data", (d: Buffer) => seen.push(Buffer.from(d)));
      s.on("close", () => {
        sockets.delete(s);
        other.destroy();
      });
      s.on("error", () => undefined);
    }
  });
  return new Promise<{ port: number; seen: Buffer[]; cut(): void; close(): void }>((resolve) =>
    srv.listen(0, "127.0.0.1", () =>
      resolve({
        port: (srv.address() as net.AddressInfo).port,
        seen,
        cut: () => sockets.forEach((s) => s.destroy()),
        close: () => {
          sockets.forEach((s) => s.destroy());
          srv.close();
        },
      }),
    ),
  );
}

function spawnAgent() {
  agentLog = "";
  agent = spawn(process.execPath, ["dist/main.js"], { cwd: agentDir, env: agentEnv, stdio: ["ignore", "pipe", "pipe"] });
  agent.stdout!.on("data", (d: Buffer) => (agentLog += d.toString()));
  agent.stderr!.on("data", (d: Buffer) => (agentLog += d.toString()));
}

const count = (log: string, text: string) => log.split(text).length - 1;

beforeAll(async () => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-sealed-"));
  const root = path.join(base, "sandbox");
  fs.mkdirSync(root);
  const port = await freePort();
  const tls = proxyCertificate();
  proxy = await startTlsProxy(port, tls);
  fs.writeFileSync(path.join(base, "proxy-ca.pem"), tls.caPem);
  origin = `http://localhost:${port}`;
  const enrolFile = path.join(base, "data", "agent-enrol");

  const serverEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    OUTPOST_AUDIT_LOG: path.join(base, "logs", "audit.jsonl"),
    OUTPOST_DB: path.join(base, "data", "outpost.db"),
    OUTPOST_USERNAME: "tester",
    OUTPOST_PASSWORD_HASH: await hashPassword(PASSWORD),
    OUTPOST_PORT: String(port),
    // The sealed link, reached through the proxy's address: what goes into enrolment codes.
    OUTPOST_AGENT_LINK: "sealed",
    OUTPOST_AGENT_PUBLIC_URL: `wss://localhost:${proxy.port}/agent`,
    OUTPOST_TRUST_PROXY: "true",
    OUTPOST_AGENT_ENROL_FILE: enrolFile,
    OUTPOST_LINK_GRACE_MS: "3000",
    OUTPOST_LINK_HEARTBEAT_MS: "1000",
    OUTPOST_WEB_DIR: path.join(base, "no-web"),
    AI_GATEWAY_URL: "http://127.0.0.1:9",
    AI_GATEWAY_KEY: "air_test",
  };
  agentEnv = {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    OUTPOST_ENV_FILE: path.join(base, "no.env"),
    OUTPOST_ALLOWED_ROOT: root,
    OUTPOST_AGENT_AUDIT_LOG: path.join(base, "logs", "agent-audit.jsonl"),
    OUTPOST_AGENT_DB: path.join(base, "agent-data", "agent.db"),
    OUTPOST_SNAPSHOTS_DIR: path.join(base, "agent-data", "snapshots"),
    OUTPOST_AGENT_ENROL_FILE: enrolFile,
    OUTPOST_AGENT_IDENTITY_DIR: path.join(base, "agent-data", "identity"),
    OUTPOST_LINK_GRACE_MS: "3000",
    OUTPOST_LINK_HEARTBEAT_MS: "1000",
    OUTPOST_RENEW_BEFORE_HOURS: "100000",
    OUTPOST_RECONNECT_MAX_MS: "500",
    OUTPOST_COMMAND_SANDBOX: "none",
    OUTPOST_MCP_CONFIG: path.join(serverDir, "..", "..", "mcp.json"),
    // The proxy's "public" certificate is trusted the normal way, as Let's Encrypt is on a real server.
    NODE_EXTRA_CA_CERTS: path.join(base, "proxy-ca.pem"),
  };

  server = spawn(process.execPath, ["dist/main.js"], { cwd: serverDir, env: serverEnv, stdio: ["ignore", "pipe", "pipe"] });
  server.stdout!.on("data", (d: Buffer) => (serverLog += d.toString()));
  server.stderr!.on("data", (d: Buffer) => (serverLog += d.toString()));
  await until(() => fs.existsSync(enrolFile), "the local enrolment code");
}, 30_000);

afterAll(async () => {
  server?.kill();
  agent?.kill();
  proxy?.close();
  await new Promise((r) => setTimeout(r, 300));
  fs.rmSync(base, { recursive: true, force: true });
});

async function loginCookie() {
  const res = await fetch(`${origin}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ username: "tester", password: PASSWORD }),
  });
  expect(res.status).toBe(200);
  return (res.headers.get("set-cookie") ?? "").split(";")[0]!;
}

const api = (method: string, url: string, cookie: string, body?: unknown) =>
  fetch(`${origin}${url}`, {
    method,
    headers: { cookie, origin, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });

describe("sealed link through a TLS-terminating proxy", () => {
  let code = "";

  it("enrols and connects through the proxy", async () => {
    code = fs.readFileSync(path.join(base, "data", "agent-enrol"), "utf8").trim();
    spawnAgent();
    await until(() => serverLog.includes("Agent connected"), "the agent to connect");
    expect(agentLog).toMatch(/Enrolled as "This computer"/);
    expect(serverLog).toMatch(/Waiting for the agent at wss:\/\/localhost:\d+\/agent \(sealed link/);
  });

  it("the proxy never saw the enrolment code or the link's messages in plain text", () => {
    const all = Buffer.concat(proxy.seen).toString("latin1");
    // The upgrade request is plain HTTP (as through any proxy)...
    expect(all).toContain("GET /agent HTTP/1.1");
    // ...but nothing Outpost sends inside the link is readable: not the code, the hello or a message.
    const secret = Buffer.from(code.replace(/^outpost1\./, "").replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const oneTime = JSON.parse(secret).c as string;
    expect(all).not.toContain(oneTime);
    expect(all).not.toContain('"hello"');
    expect(all).not.toContain('"workspaces"');
    expect(all).not.toContain("BEGIN PRIVATE KEY");
  });

  it("asks the agent something over the link (a request and its answer)", async () => {
    const cookie = await loginCookie();
    const res = await api("GET", "/api/admin/tools", cookie);
    expect(res.status).toBe(200);
    const agents = await (await api("GET", "/api/admin/agents", cookie)).json();
    expect(agents.items.find((a: any) => a.connected)).toMatchObject({ name: "This computer", version: "0.8.0" });
  });

  it("comes back after the connection drops", async () => {
    const before = count(agentLog, "Sealed link handshake failed");
    proxy.cut();
    await until(() => /Back with the gateway; resumed|Connected to the gateway/.test(agentLog.slice(agentLog.lastIndexOf("Lost the gateway"))), "the agent to come back");
    expect(count(agentLog, "Sealed link handshake failed")).toBe(before);
    const cookie = await loginCookie();
    expect((await api("GET", "/api/admin/tools", cookie)).status).toBe(200);
  });

  it("a revoked agent is cut off and can't get back in", async () => {
    const cookie = await loginCookie();
    const agents = await (await api("GET", "/api/admin/agents", cookie)).json();
    const id = agents.items.find((a: any) => a.status === "active").id;
    expect((await api("POST", `/api/admin/agents/${id}/revoke`, cookie, { confirmPassword: PASSWORD })).status).toBe(201);
    await until(() => agentLog.includes("ended this agent's access") || agentLog.includes("refused this agent's certificate"), "the agent to be cut off");
    // It keeps trying with its old certificate, and is refused each time.
    await until(() => serverLog.includes("agent_refused") || fs.readFileSync(path.join(base, "logs", "audit.jsonl"), "utf8").includes('"certificate revoked or unknown"'), "a refused reconnect");
    const after = await (await api("GET", "/api/admin/agents", cookie)).json();
    expect(after.items.some((a: any) => a.connected)).toBe(false);
  });
});
