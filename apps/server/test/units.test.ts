import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Conversation } from "../src/agent/conversation.js";
import { AuthService, readCookie, SESSION_COOKIE } from "../src/auth/auth.service.js";
import { hashPassword, verifyPassword } from "../src/auth/password.js";
import { loadConfig } from "../src/config.js";
import { checkUpgrade } from "../src/ws/ws.server.js";

const PASSWORD = "correct horse battery";
const hash = await hashPassword(PASSWORD);

describe("password", () => {
  it("verifies the right password and refuses the wrong one", async () => {
    expect(await verifyPassword(PASSWORD, hash)).toBe(true);
    expect(await verifyPassword("wrong password!!", hash)).toBe(false);
    expect(await verifyPassword(PASSWORD, "garbage")).toBe(false);
  });
  it("refuses short passwords", async () => {
    await expect(hashPassword("short")).rejects.toThrow(/12/);
  });
});

describe("AuthService", () => {
  const make = (now = () => Date.now()) => new AuthService({ username: "sneha", passwordHash: hash, sessionHours: 1 }, now);

  it("logs in and validates the session", async () => {
    const auth = make();
    const r = await auth.login("sneha", PASSWORD, "1.1.1.1");
    expect("session" in r).toBe(true);
    if ("session" in r) expect(auth.validate(r.session.token)?.user).toBe("sneha");
  });

  it("gives the same answer for a wrong user and a wrong password", async () => {
    const auth = make();
    const a = await auth.login("nobody", PASSWORD, "1.1.1.1");
    const b = await auth.login("sneha", "not the password", "1.1.1.1");
    expect(a).toEqual(b);
  });

  it("limits failed attempts per IP", async () => {
    const auth = make();
    for (let i = 0; i < 5; i++) await auth.login("sneha", "nope nope nope", "2.2.2.2");
    const blocked = await auth.login("sneha", PASSWORD, "2.2.2.2");
    expect(blocked).toMatchObject({ status: 429 });
    const other = await auth.login("sneha", PASSWORD, "3.3.3.3");
    expect("session" in other).toBe(true);
  });

  it("expires sessions and logs out", async () => {
    let t = 1_000_000;
    const auth = make(() => t);
    const r = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r)) throw new Error("login failed");
    t += 3_600_001;
    expect(auth.validate(r.session.token)).toBeNull();

    const r2 = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r2)) throw new Error("login failed");
    auth.logout(r2.session.token);
    expect(auth.validate(r2.session.token)).toBeNull();
  });

  it("reads the session cookie", () => {
    expect(readCookie(`a=1; ${SESSION_COOKIE}=abc%3D; b=2`, SESSION_COOKIE)).toBe("abc=");
    expect(readCookie(undefined, SESSION_COOKIE)).toBeUndefined();
  });
});

describe("WebSocket upgrade check", () => {
  const origins = new Set(["http://localhost:3000"]);
  const auth = { validate: (t?: string) => (t === "good" ? { token: "good", user: "sneha", expiresAt: 0 } : null) };
  const req = (url: string, headers: Record<string, string>) => ({ url, headers });

  it("accepts the right path, origin and cookie", () => {
    const v = checkUpgrade(req("/ws", { origin: "http://localhost:3000", cookie: `${SESSION_COOKIE}=good` }), origins, auth);
    expect(v.ok).toBe(true);
  });
  it("refuses another site's origin (cross-site WebSocket hijacking)", () => {
    const v = checkUpgrade(req("/ws", { origin: "https://evil.example", cookie: `${SESSION_COOKIE}=good` }), origins, auth);
    expect(v).toMatchObject({ ok: false, status: 403 });
  });
  it("refuses a missing origin", () => {
    expect(checkUpgrade(req("/ws", { cookie: `${SESSION_COOKIE}=good` }), origins, auth)).toMatchObject({ status: 403 });
  });
  it("refuses without a valid session", () => {
    const v = checkUpgrade(req("/ws", { origin: "http://localhost:3000", cookie: `${SESSION_COOKIE}=bad` }), origins, auth);
    expect(v).toMatchObject({ ok: false, status: 401 });
  });
  it("ignores other paths", () => {
    expect(checkUpgrade(req("/other", { origin: "http://localhost:3000" }), origins, auth)).toMatchObject({ status: 404 });
  });
});

describe("Conversation approvals", () => {
  const req = { step: 1, tool: "create_folder", args: { path: "x" }, why: "because" };

  it("resolves once; a second answer to the same id is refused", async () => {
    const c = new Conversation("t", "sneha", 60_000);
    const sent: any[] = [];
    c.attach({ send: (m) => sent.push(m) });
    const p = c.requestApproval(req);
    const id = sent.find((m) => m.type === "approval_request").id;
    expect(c.answer(id, true)).toBe(true);
    expect(await p).toBe("approved");
    expect(c.answer(id, true)).toBe(false);
  });

  it("expires", async () => {
    vi.useFakeTimers();
    const c = new Conversation("t", "sneha", 1_000);
    const p = c.requestApproval(req);
    vi.advanceTimersByTime(1_001);
    expect(await p).toBe("expired");
    vi.useRealTimers();
  });

  it("Stop rejects what is waiting and aborts the run", async () => {
    const c = new Conversation("t", "sneha", 60_000);
    c.abort = new AbortController();
    const p = c.requestApproval(req);
    c.stop();
    expect(await p).toBe("stopped");
    expect(c.abort.signal.aborted).toBe(true);
  });

  it("trims long histories from the oldest instruction", () => {
    const c = new Conversation("t", "sneha", 1);
    const msgs = Array.from({ length: 80 }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: `m${i}` }) as const);
    c.setHistory([...msgs]);
    expect(c.history.length).toBeLessThanOrEqual(60);
    expect(c.history[0]!.role).toBe("user");
  });
});

describe("config", () => {
  const base = {
    AI_GATEWAY_KEY: "air_x",
    OUTPOST_USERNAME: "u",
    OUTPOST_PASSWORD_HASH: "h",
    OUTPOST_ALLOWED_ROOT: path.join(os.tmpdir(), "sandbox"),
  };
  it("refuses an audit log inside the allowed folder", () => {
    expect(() => loadConfig({ ...base, OUTPOST_AUDIT_LOG: path.join(os.tmpdir(), "sandbox", "audit.jsonl") })).toThrow(/outside/);
  });
  it("allows only local origins unless public ones are listed", () => {
    const cfg = loadConfig({ ...base, OUTPOST_PORT: "3000" });
    expect(cfg.allowedOrigins.has("http://localhost:3000")).toBe(true);
    expect(cfg.allowedOrigins.has("https://outpost.example.com")).toBe(false);
    expect(cfg.cookieSecure).toBe(false);
    const pub = loadConfig({ ...base, OUTPOST_PUBLIC_ORIGINS: "https://outpost.example.com", OUTPOST_HOST: "0.0.0.0" });
    expect(pub.allowedOrigins.has("https://outpost.example.com")).toBe(true);
    expect(pub.cookieSecure).toBe(true);
  });
});
