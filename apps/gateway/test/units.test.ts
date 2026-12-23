import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Conversation } from "../src/agent/conversation.js";
import { ConversationsService, DEFAULT_TITLE } from "../src/agent/conversations.service.js";
import { modelChoice } from "../src/agent/models.js";
import { AuthService, readCookie, SESSION_COOKIE } from "../src/auth/auth.service.js";
import { base32Decode, base32Encode, codeAt, hashRecoveryCode, newRecoveryCodes, newSecret, otpauthUri, stepOf, verifyCode } from "../src/auth/totp.js";
import { Store } from "../src/db/store.js";
import { hashPassword, verifyPassword } from "../src/auth/password.js";
import { loadConfig } from "../src/config.js";
import type { ServerConfig } from "../src/config.js";
import { WorkspaceError, WorkspacesService } from "../src/workspaces/workspaces.service.js";
import { AgentError, NOT_CONNECTED } from "../src/agent/agent-link.service.js";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import tls from "node:tls";
import { LinkPeer, decodeEnrolment, encodeEnrolment } from "@outpost/shared";
import { CaService } from "../src/link/ca.service.js";
import { BundlesService } from "../src/install/bundles.service.js";
import { AiService, NO_AI_KEY } from "../src/agent/ai.service.js";
import http from "node:http";
import { issue } from "../src/link/x509.js";
import { checkUpgrade } from "../src/ws/ws.server.js";
import { Database } from "../src/db/database.js";
import type { AuditService } from "../src/audit/audit.service.js";
import { PERMISSION_MODES as SHARED_MODES } from "@outpost/shared";
import { PERMISSION_MODES as AGENT_MODES } from "@outpost/agent";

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

const memoryStore = () =>
  Store.open({ dbFile: ":memory:", model: "small", maxRetentionDays: 30, firstAdmin: { username: "sneha", passwordHash: hash } });

describe("AuthService", () => {
  const make = (now = () => Date.now()) => {
    const store = memoryStore();
    return { store, auth: new AuthService(store.users, { sessionHours: 1 }, now) };
  };

  it("creates the first admin from .env, only when there are no users", () => {
    const { store } = make();
    expect(store.users.list().map((u) => [u.username, u.role])).toEqual([["sneha", "admin"]]);
    store.seedFirstAdmin({ username: "other", passwordHash: hash });
    expect(store.users.count()).toBe(1);
    expect(() => Store.open({ dbFile: ":memory:", model: "small", maxRetentionDays: 30, firstAdmin: null })).toThrow(/first admin/);
  });

  it("logs in, validates the session and carries the role", async () => {
    const { auth } = make();
    const r = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r)) throw new Error("login failed");
    expect(auth.validate(r.session.token)).toMatchObject({ user: "sneha", role: "admin" });
  });

  it("usernames are not case-sensitive", async () => {
    const { auth } = make();
    expect("session" in (await auth.login("SNEHA", PASSWORD, "1.1.1.1"))).toBe(true);
  });

  it("gives the same answer for a wrong user, a wrong password and a disabled user", async () => {
    const { auth, store } = make();
    store.users.create("ravi", hash, "user");
    const a = await auth.login("nobody", PASSWORD, "1.1.1.1");
    const b = await auth.login("sneha", "not the password", "1.1.1.2");
    store.users.update(store.users.credentials("ravi")!.user.id, { disabled: true });
    const c = await auth.login("ravi", PASSWORD, "1.1.1.3");
    expect(a).toEqual(b);
    expect(c).toEqual(b);
  });

  it("disabling a user or changing a role takes effect on the next request", async () => {
    const { auth, store } = make();
    const ravi = store.users.create("ravi", hash, "admin");
    const r = await auth.login("ravi", PASSWORD, "1.1.1.1");
    if (!("session" in r)) throw new Error("login failed");
    store.users.update(ravi.id, { role: "user" });
    expect(auth.validate(r.session.token)?.role).toBe("user");
    store.users.update(ravi.id, { disabled: true });
    expect(auth.validate(r.session.token)).toBeNull();
  });

  it("confirms the password for admin changes, and counts failures", async () => {
    const { auth } = make();
    const r = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r)) throw new Error("login failed");
    expect(await auth.confirm(r.session, PASSWORD, undefined, "1.1.1.1")).toEqual({ ok: true });
    expect(await auth.confirm(r.session, undefined, undefined, "1.1.1.1")).toEqual({ ok: false, reason: "password" });
    for (let i = 0; i < 5; i++) await auth.confirm(r.session, "wrong wrong wrong", undefined, "4.4.4.4");
    expect(await auth.confirm(r.session, PASSWORD, undefined, "4.4.4.4")).toEqual({ ok: false, reason: "limited" });
  });

  it("with 2FA required, an account without it can only set it up; after that, everything works", async () => {
    const t = 1_700_000_000_000;
    const store = memoryStore();
    const auth = new AuthService(store.users, { sessionHours: 1, requireTwoFactor: true }, () => t);
    const r = await auth.login("sneha", PASSWORD, "5.5.5.5");
    if (!("session" in r)) throw new Error("login failed");
    expect(auth.twoFactorRequired).toBe(true);
    expect(auth.mustSetUpTwoFactor(r.session)).toBe(true);
    // Every ordinary check refuses it; only the setup (and /api/me, logout) may see it.
    expect(auth.validate(r.session.token)).toBeNull();
    expect(auth.validate(r.session.token, true)?.user).toBe("sneha");
    const { secret } = auth.startTwoFactor(r.session);
    expect(auth.finishTwoFactor(r.session, codeAt(secret, stepOf(t)), "5.5.5.5")).toHaveLength(10);
    expect(auth.mustSetUpTwoFactor(r.session)).toBe(false);
    expect(auth.validate(r.session.token)?.user).toBe("sneha");
    // Not required: nothing changes for accounts without 2FA.
    const relaxed = new AuthService(memoryStore().users, { sessionHours: 1 });
    const r2 = await relaxed.login("sneha", PASSWORD, "6.6.6.6");
    if (!("session" in r2)) throw new Error("login failed");
    expect(relaxed.validate(r2.session.token)?.user).toBe("sneha");
  });

  it("two-factor sign-in: setup, login with a code, no replays, recovery codes, confirmations", async () => {
    let t = 1_700_000_000_000;
    const { auth, store } = make(() => t);
    const first = await auth.login("sneha", PASSWORD, "5.5.5.5");
    if (!("session" in first)) throw new Error("login failed");
    const session = first.session;

    // Setup is proven with a code before anything is saved.
    const { secret, uri } = auth.startTwoFactor(session);
    expect(uri).toContain(`secret=${secret}`);
    expect(store.users.byId(session.userId)!.twoFactor).toBe(false);
    expect(auth.finishTwoFactor(session, "000000" === codeAt(secret, stepOf(t)) ? "111111" : "000000", "5.5.5.5")).toBeNull();
    const step = stepOf(t);
    const codes = auth.finishTwoFactor(session, codeAt(secret, step), "5.5.5.5");
    expect(codes).toHaveLength(10);
    expect(store.users.byId(session.userId)!.twoFactor).toBe(true);
    // Only hashes are stored.
    expect(JSON.stringify(store.users.twoFactorOf(session.userId))).not.toContain(codes![0]);

    // The password alone now asks for the code; no session yet.
    expect(await auth.login("sneha", PASSWORD, "5.5.5.5")).toEqual({ codeRequired: true });
    expect(await auth.login("sneha", "wrong wrong wrong", "5.5.5.5", codeAt(secret, step))).toMatchObject({ status: 401 });
    // The code that turned it on can't be used again.
    expect(await auth.login("sneha", PASSWORD, "5.5.5.5", codeAt(secret, step))).toMatchObject({ status: 401 });
    t += 30_000;
    const ok = await auth.login("sneha", PASSWORD, "5.5.5.5", codeAt(secret, step + 1));
    expect(ok).toMatchObject({ factor: "app" });
    expect(await auth.login("sneha", PASSWORD, "6.6.6.6", codeAt(secret, step + 1))).toMatchObject({ status: 401 }); // replay

    // Recovery codes work once, in any case or spacing.
    expect(await auth.login("sneha", PASSWORD, "6.6.6.6", ` ${codes![0]!.toUpperCase()} `)).toMatchObject({ factor: "recovery" });
    expect(await auth.login("sneha", PASSWORD, "7.7.7.7", codes![0])).toMatchObject({ status: 401 });
    expect(auth.recoveryCodesLeft(session.userId)).toBe(9);

    // Confirmations need the code too.
    expect(await auth.confirm(session, PASSWORD, undefined, "8.8.8.8")).toEqual({ ok: false, reason: "code" });
    t += 30_000;
    expect(await auth.confirm(session, PASSWORD, codeAt(secret, step + 2), "8.8.8.8")).toEqual({ ok: true, factor: "app" });

    const renewed = auth.renewRecoveryCodes(session.userId)!;
    expect(await auth.login("sneha", PASSWORD, "9.9.9.9", codes![1])).toMatchObject({ status: 401 }); // old ones are gone
    expect(await auth.login("sneha", PASSWORD, "9.9.9.8", renewed[0])).toMatchObject({ factor: "recovery" });

    auth.disableTwoFactor(session.userId);
    expect(await auth.login("sneha", PASSWORD, "9.9.9.7")).toHaveProperty("session");
  });

  it("an expired setup can't be finished", async () => {
    let t = 1_700_000_000_000;
    const { auth } = make(() => t);
    const r = await auth.login("sneha", PASSWORD, "1.2.3.4");
    if (!("session" in r)) throw new Error("login failed");
    const { secret } = auth.startTwoFactor(r.session);
    t += 11 * 60_000;
    expect(auth.finishTwoFactor(r.session, codeAt(secret, stepOf(t)), "1.2.3.4")).toBeNull();
  });

  it("limits failed attempts per IP", async () => {
    const { auth } = make();
    for (let i = 0; i < 5; i++) await auth.login("sneha", "nope nope nope", "2.2.2.2");
    const blocked = await auth.login("sneha", PASSWORD, "2.2.2.2");
    expect(blocked).toMatchObject({ status: 429 });
    const other = await auth.login("sneha", PASSWORD, "3.3.3.3");
    expect("session" in other).toBe(true);
  });

  it("expires sessions, logs out, and ends all of a user's sessions", async () => {
    let t = 1_000_000;
    const { auth } = make(() => t);
    const r = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r)) throw new Error("login failed");
    t += 3_600_001;
    expect(auth.validate(r.session.token)).toBeNull();

    const r2 = await auth.login("sneha", PASSWORD, "1.1.1.1");
    const r3 = await auth.login("sneha", PASSWORD, "1.1.1.1");
    if (!("session" in r2) || !("session" in r3)) throw new Error("login failed");
    expect(auth.endSessionsOf(r2.session.userId, r3.session.token)).toEqual([r2.session.token]);
    expect(auth.validate(r2.session.token)).toBeNull();
    expect(auth.validate(r3.session.token)).not.toBeNull();
    auth.logout(r3.session.token);
    expect(auth.validate(r3.session.token)).toBeNull();
  });

  it("reads the session cookie", () => {
    expect(readCookie(`a=1; ${SESSION_COOKIE}=abc%3D; b=2`, SESSION_COOKIE)).toBe("abc=");
    expect(readCookie(undefined, SESSION_COOKIE)).toBeUndefined();
  });
});

describe("admin settings", () => {
  it("defaults to every model, the config model and the longest retention", () => {
    const s = memoryStore().settings.get();
    expect(s).toEqual({ allowedModels: ["micro", "small", "medium", "high"], defaultModel: "small", retentionDays: 30 });
  });
  it("can only tighten the server's limits", () => {
    const settings = memoryStore().settings;
    expect(() => settings.set({ allowedModels: ["small"], defaultModel: "small", retentionDays: 31 })).toThrow(/between 1 and 30/);
    expect(() => settings.set({ allowedModels: [], defaultModel: "small", retentionDays: 5 })).toThrow(/at least one/);
    expect(() => settings.set({ allowedModels: ["micro"], defaultModel: "small", retentionDays: 5 })).toThrow(/default/);
    expect(settings.set({ allowedModels: ["micro", "small"], defaultModel: "micro", retentionDays: 5 }).retentionDays).toBe(5);
  });
  it("offers only models the admin allowed and the key may use", () => {
    const settings = memoryStore().settings;
    settings.set({ allowedModels: ["small", "medium"], defaultModel: "medium", retentionDays: 30 });
    expect(modelChoice(settings, null)).toEqual({ allowed: ["small", "medium"], default: "medium" });
    expect(modelChoice(settings, ["micro", "small"])).toEqual({ allowed: ["small"], default: "small" });
  });
});

describe("saved conversations", () => {
  const audit = { record: () => undefined } as any;
  const cfg = { approvalSeconds: 60 } as any;
  const setup = () => {
    const store = memoryStore();
    const owner = store.users.credentials("sneha")!.user.id;
    const other = store.users.create("ravi", hash, "user").id;
    const ws = store.workspaces.create({ name: "w", path: os.tmpdir(), mode: "write", writeExtensions: null }).id;
    return { store, owner, other, ws, svc: new ConversationsService(cfg, store, audit) };
  };

  it("saves the timeline and history, and only the owner can open it", () => {
    const { store, owner, other, ws, svc } = setup();
    const c = svc.create(owner, ws, "small");
    c.broadcast({ type: "user_message", text: "hi", at: "t" });
    c.broadcast({ type: "busy", busy: true }); // not part of the timeline
    c.broadcast({ type: "reply", status: "finished", text: "done", at: "t" });
    c.setHistory([{ role: "user", content: "hi" }]);
    svc.finishRun(c, { input: 10, output: 2, cached: 1 });
    svc.release(c);

    // A fresh service, as after a restart, reads it back.
    const again = new ConversationsService(cfg, store, audit).open(c.id, owner)!;
    const shown: any[] = [];
    again.replay({ send: (m) => shown.push(m) });
    expect(shown.map((m) => m.type)).toEqual(["user_message", "reply"]);
    expect(again.history).toEqual([{ role: "user", content: "hi" }]);
    expect(again.meta.tokens).toEqual({ input: 10, output: 2, cached: 1 });

    expect(svc.open(c.id, other)).toBeNull();
    expect(svc.list(other)).toEqual([]);
    expect(svc.rename(c.id, other, "x")).toBe(false);
    expect(svc.delete(c.id, other)).toBe(false);
    expect(svc.exportMarkdown(c.id, other)).toBeNull();
  });

  it("after a restart, open approvals are expired and a running instruction is marked stopped", async () => {
    const { store, owner, ws, svc } = setup();
    const c = svc.create(owner, ws, "small");
    c.broadcast({ type: "user_message", text: "make it", at: "t" });
    c.broadcast({ type: "approval_request", id: "a1", tool: "write_file", args: {}, why: "", expiresAt: "t" });
    // ...the server stops here.
    const again = new ConversationsService(cfg, store, audit).open(c.id, owner)!;
    const shown: any[] = [];
    again.replay({ send: (m) => shown.push(m) });
    expect(shown.at(-2)).toMatchObject({ type: "approval_closed", id: "a1", outcome: "expired" });
    expect(shown.at(-1)).toMatchObject({ type: "reply", status: "stopped" });
    // The approval cannot be used.
    expect(await again.answer("a1", true)).toMatch(/no longer open/);
  });

  it("names a conversation after its first instruction, and can be renamed", () => {
    const { owner, ws, svc } = setup();
    const c = svc.create(owner, ws, "small");
    expect(c.meta.title).toBe(DEFAULT_TITLE);
    svc.titleFromFirstInstruction(c, "Create notes/todo.md\nwith a list");
    expect(svc.list(owner)[0]!.title).toBe("Create notes/todo.md");
    svc.titleFromFirstInstruction(c, "something else");
    expect(svc.list(owner)[0]!.title).toBe("Create notes/todo.md");
    svc.rename(c.id, owner, "Mine");
    expect(svc.list(owner)[0]!.title).toBe("Mine");
  });

  it("delete stops it, tells the tabs, and removes it for good", () => {
    const { store, owner, ws, svc } = setup();
    const c = svc.create(owner, ws, "small");
    c.broadcast({ type: "user_message", text: "secret-ish", at: "t" });
    let dropped = false;
    c.attach({ send: () => undefined, dropped: () => (dropped = true) });
    expect(svc.delete(c.id, owner)).toBe(true);
    expect(dropped).toBe(true);
    expect(store.conversations.get(c.id)).toBeNull();
    expect(store.conversations.fullTimeline(c.id)).toEqual([]);
  });

  it("deletes conversations older than the retention period", () => {
    const { store, owner, ws, svc } = setup();
    const old = svc.create(owner, ws, "small");
    const recent = svc.create(owner, ws, "small");
    svc.release(old);
    store.database.db.prepare("UPDATE conversations SET updated_at = ? WHERE id = ?").run("2000-01-01T00:00:00.000Z", old.id);
    svc.cleanup();
    expect(store.conversations.get(old.id)).toBeNull();
    expect(store.conversations.get(recent.id)).not.toBeNull();
  });

  it("exports Markdown", () => {
    const { owner, ws, svc } = setup();
    const c = svc.create(owner, ws, "small");
    c.broadcast({ type: "user_message", text: "List files", at: "t1" });
    c.broadcast({ type: "reply", status: "finished", text: "Two files.", at: "t2" });
    const out = svc.exportMarkdown(c.id, owner)!;
    expect(out.markdown).toContain("## You · t1");
    expect(out.markdown).toContain("Two files.");
  });
});

describe("WebSocket upgrade check", () => {
  const origins = new Set(["http://localhost:3000"]);
  const auth = { validate: (t?: string) => (t === "good" ? { token: "good", userId: 1, user: "sneha", role: "admin" as const, expiresAt: 0 } : null) };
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

const conv = (approvalMs: number) =>
  new Conversation({
    meta: { id: "c", userId: 1, title: "t", model: "small", createdAt: "", updatedAt: "", tokens: { input: 0, output: 0, cached: 0 }, mode: "ask", autoUntil: null, autoReturn: null },
    approvalMs,
  });

describe("Conversation approvals", () => {
  const req = { step: 1, tool: "create_folder", args: { path: "x" }, why: "because" };

  it("resolves once; a second answer to the same id is refused", async () => {
    const c = conv(60_000);
    const sent: any[] = [];
    c.attach({ send: (m) => sent.push(m) });
    const p = c.requestApproval(req);
    const id = sent.find((m) => m.type === "approval_request").id;
    expect(await c.answer(id, true)).toBeNull();
    expect(await p).toBe("approved");
    expect(await c.answer(id, true)).toMatch(/no longer open/);
  });

  it("with a check (the agent and the passkey), a refusal keeps it open, and it can't expire while checking", async () => {
    vi.useFakeTimers();
    const c = conv(1_000);
    const sent: any[] = [];
    c.attach({ send: (m) => sent.push(m) });
    let answerCheck: (v: string | null) => void = () => undefined;
    const checks: unknown[] = [];
    const p = c.requestApproval(req, undefined, { challenge: "abc", credentials: ["k1"] }, (a) => {
      checks.push(a);
      return new Promise((r) => (answerCheck = r));
    });
    const open = sent.find((m) => m.type === "approval_request");
    expect(open.signing).toEqual({ challenge: "abc", credentials: ["k1"] });

    const first = c.answer(open.id, true);
    expect(await c.answer(open.id, true)).toMatch(/no longer open/); // one check at a time
    vi.advanceTimersByTime(5_000); // past its expiry: still waiting for the check
    answerCheck("The passkey signature is not valid.");
    expect(await first).toBe("The passkey signature is not valid.");
    expect(sent.some((m) => m.type === "approval_closed")).toBe(false);

    const second = c.answer(open.id, true, { id: "k1", clientDataJSON: "", authenticatorData: "", signature: "" });
    answerCheck(null);
    expect(await second).toBeNull();
    expect(await p).toBe("approved");
    expect(checks).toHaveLength(2);
    // Rejecting needs no check.
    const sent2: any[] = [];
    const c2 = conv(60_000);
    c2.attach({ send: (m) => sent2.push(m) });
    const p2 = c2.requestApproval(req, undefined, undefined, async () => "never asked");
    expect(await c2.answer(sent2[0].id, false)).toBeNull();
    expect(await p2).toBe("rejected");
    vi.useRealTimers();
  });

  it("expires", async () => {
    vi.useFakeTimers();
    const c = conv(1_000);
    const p = c.requestApproval(req);
    vi.advanceTimersByTime(1_001);
    expect(await p).toBe("expired");
    vi.useRealTimers();
  });

  it("Stop rejects what is waiting and aborts the run", async () => {
    const c = conv(60_000);
    c.abort = new AbortController();
    const p = c.requestApproval(req);
    c.stop();
    expect(await p).toBe("stopped");
    expect(c.abort.signal.aborted).toBe(true);
  });

  it("trims long histories from the oldest instruction", () => {
    const c = conv(1);
    const msgs = Array.from({ length: 80 }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: `m${i}` }) as const);
    c.setHistory([...msgs]);
    expect(c.history.length).toBeLessThanOrEqual(60);
    expect(c.history[0]!.role).toBe("user");
  });
});

describe("workspaces on the gateway", () => {
  type Call = { method: string; params: any };
  /** Stands in for the agent link: answers check_workspace and info like an agent with one root. */
  const fakeLink = (root = "/srv/root") => {
    const calls: Call[] = [];
    const pushed: any[][] = [];
    const hello: ((h: any) => unknown)[] = [];
    const link = {
      connected: true,
      hello: { type: "hello", version: "test", firstWorkspace: { name: "root", path: root } } as any,
      onHello: (fn: (h: any) => unknown) => hello.push(fn),
      onChange: () => undefined,
      workspaces: (items: any[]) => pushed.push(items),
      async request(method: string, params: any) {
        calls.push({ method, params });
        if (!link.connected) throw new AgentError(503, NOT_CONNECTED);
        if (method === "check_workspace") {
          if (params.path && !params.path.startsWith(root)) throw new AgentError(400, "That folder is not inside a workspace root.");
          if (params.writeExtensions?.includes("exe")) throw new AgentError(400, "The server does not allow writing these file types: exe.");
          return { path: params.path ?? null, writeExtensions: params.writeExtensions?.map((e: string) => e.replace(/^\./, "").toLowerCase()) ?? null, mcpServers: params.mcpServers };
        }
        if (method === "info") return { roots: [root], serverWriteExtensions: ["md"], mcpServers: [], problems: Object.fromEntries(pushed.at(-1)?.map((w) => [w.id, w.archived ? "archived" : null]) ?? []), suggestions: [] };
        throw new Error(method);
      },
      sayHello: async () => {
        for (const fn of hello) await fn(link.hello);
      },
    };
    return { link, calls, pushed };
  };
  const refusal = async (p: Promise<unknown>) => {
    const err = await p.catch((e) => e);
    expect(err).toBeInstanceOf(WorkspaceError);
    return err as WorkspaceError;
  };

  it("creates the first workspace from the agent's hello and gives it the older conversations", async () => {
    const store = memoryStore();
    const owner = store.users.credentials("sneha")!.user.id;
    // A conversation from before workspaces existed.
    store.database.db.prepare("INSERT INTO conversations (id, user_id, title, model, created_at, updated_at) VALUES ('old', ?, 't', 'small', 'x', 'x')").run(owner);
    const { link, pushed } = fakeLink();
    const svc = new WorkspacesService(store, link as any);
    svc.onModuleInit();
    await link.sayHello();
    const [w] = store.workspaces.list();
    expect(w).toMatchObject({ name: "root", path: "/srv/root", mode: "write", archived: false });
    expect(store.conversations.get("old")!.workspaceId).toBe(w!.id);
    expect(pushed.at(-1)).toEqual([expect.objectContaining({ id: w!.id, path: "/srv/root", maxMode: "risky" })]);
    // The next connection does not add another, but gets the list again.
    await link.sayHello();
    expect(store.workspaces.count()).toBe(1);
    expect(pushed).toHaveLength(2);
  });

  it("stores only what the agent accepted, keeps names and folders unique", async () => {
    const store = memoryStore();
    const { link, calls } = fakeLink();
    const svc = new WorkspacesService(store, link as any);
    svc.onModuleInit();
    await link.sayHello();
    expect((await refusal(svc.create({ name: "Again", path: "/srv/root", mode: "write", writeExtensions: null }))).status).toBe(409);
    expect((await refusal(svc.create({ name: "root", path: "/srv/root/a", mode: "write", writeExtensions: null }))).message).toMatch(/name/);
    expect((await refusal(svc.create({ name: "bad/name", path: "/srv/root/a", mode: "write", writeExtensions: null }))).message).toMatch(/letters/);
    expect((await refusal(svc.create({ name: "A", path: "/elsewhere", mode: "write", writeExtensions: null }))).message).toMatch(/not inside/);
    expect((await refusal(svc.create({ name: "A", path: "/srv/root/a", mode: "write", writeExtensions: ["md", "exe"] }))).message).toMatch(/exe/);
    const a = await svc.create({ name: "A", path: "/srv/root/a", mode: "write", writeExtensions: [".MD"] });
    expect(a.writeExtensions).toEqual(["md"]);
    // Renaming or archiving needs no agent check; file types do.
    const before = calls.length;
    await svc.update(a.id, { name: "B", archived: true });
    expect(calls.slice(before).some((c) => c.method === "check_workspace")).toBe(false);
    await svc.update(a.id, { writeExtensions: ["md"] });
    expect(calls.at(-1)).toMatchObject({ method: "check_workspace", params: { writeExtensions: ["md"] } });
    expect(calls.at(-1)!.params.path).toBeUndefined();
    await expect(svc.update(a.id, { name: "root" })).rejects.toThrow(/name/);
  });

  it("without the agent, no workspace can be used or added", async () => {
    const store = memoryStore();
    const { link } = fakeLink();
    const svc = new WorkspacesService(store, link as any);
    svc.onModuleInit();
    await link.sayHello();
    const a = await svc.create({ name: "A", path: "/srv/root/a", mode: "read", writeExtensions: null });
    await svc.update(a.id, { archived: true });
    expect((await svc.infos()).find((w) => w.id === a.id)).toEqual({ id: a.id, name: "A", mode: "read", maxMode: "risky", archived: true, available: false });
    expect((await svc.pickForNew())!.name).toBe("root");
    expect(await svc.pickForNew(a.id)).toBeNull();

    link.connected = false;
    expect((await svc.infos()).every((w) => !w.available)).toBe(true);
    expect(await svc.pickForNew()).toBeNull();
    expect((await svc.adminView()).items[0]).toMatchObject({ available: false, problem: NOT_CONNECTED });
    expect((await refusal(svc.create({ name: "C", path: "/srv/root/c", mode: "read", writeExtensions: null }))).status).toBe(503);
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
  it("needs no AI key or workspace roots, but keeps its database out of roots set on the same machine", () => {
    const roots = [path.join(os.tmpdir(), "r1"), path.join(os.tmpdir(), "r2")];
    const { OUTPOST_ALLOWED_ROOT: _r, AI_GATEWAY_KEY: _k, ...bare } = base;
    expect(loadConfig(bare)).toMatchObject({ agentHost: "127.0.0.1", agentPort: 3001, agentUrl: "wss://localhost:3001/agent", agentHostname: "localhost" });
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(","), OUTPOST_DB: path.join(roots[1]!, "x.db") })).toThrow(/outside/);
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: "relative/path" })).toThrow(/absolute/);
    expect(() => loadConfig({ ...bare, OUTPOST_AGENT_PORT: "3000", OUTPOST_PORT: "3000" })).toThrow(/differ/);
    expect(loadConfig({ ...bare, OUTPOST_AGENT_PUBLIC_URL: "wss://gw.example.com:8443/agent" })).toMatchObject({ agentUrl: "wss://gw.example.com:8443/agent", agentHostname: "gw.example.com" });
    expect(() => loadConfig({ ...bare, OUTPOST_AGENT_PUBLIC_URL: "ws://gw.example.com/agent" })).toThrow(/wss/);
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(","), OUTPOST_CA_DIR: path.join(roots[0]!, "ca") })).toThrow(/outside/);
  });
  it("turns on Secure cookies for an https address, and trusts a proxy only when asked", () => {
    expect(loadConfig(base)).toMatchObject({ cookieSecure: false, trustProxy: false });
    const tunnel = loadConfig({ ...base, OUTPOST_PUBLIC_ORIGINS: "https://outpost.example.ts.net", OUTPOST_TRUST_PROXY: "true" });
    expect(tunnel).toMatchObject({ cookieSecure: true, trustProxy: true });
    expect(loadConfig({ ...base, OUTPOST_PUBLIC_ORIGINS: "https://x.example", OUTPOST_COOKIE_SECURE: "false" }).cookieSecure).toBe(false);
    expect(loadConfig({ ...base, OUTPOST_HOST: "10.0.0.5" }).cookieSecure).toBe(true);
  });

  it("believes X-Forwarded-For only from this machine", async () => {
    const { default: Fastify } = await import("fastify");
    const app = Fastify({ trustProxy: ["127.0.0.1", "::1"] });
    app.get("/ip", (req) => ({ ip: req.ip }));
    const ip = async (remoteAddress: string) =>
      (await app.inject({ url: "/ip", remoteAddress, headers: { "x-forwarded-for": "203.0.113.7" } })).json().ip;
    expect(await ip("127.0.0.1")).toBe("203.0.113.7");
    expect(await ip("198.51.100.2")).toBe("198.51.100.2"); // not from this machine: the header is ignored
    await app.close();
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

describe("TOTP", () => {
  // RFC 6238, appendix B (SHA-1), last 6 digits.
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  it("matches the RFC test values", () => {
    expect(secret).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(base32Decode(secret).toString()).toBe("12345678901234567890");
    for (const [seconds, code] of [
      [59, "287082"],
      [1111111109, "081804"],
      [1111111111, "050471"],
      [1234567890, "005924"],
      [2000000000, "279037"],
    ] as const) {
      expect(codeAt(secret, stepOf(seconds * 1000))).toBe(code);
    }
  });

  it("accepts one step of drift, nothing more, and never a used step", () => {
    const now = 1111111109_000;
    const step = stepOf(now);
    expect(verifyCode(secret, "081804", now, null)).toBe(step);
    expect(verifyCode(secret, "081 804", now, null)).toBe(step);
    expect(verifyCode(secret, codeAt(secret, step - 1), now, null)).toBe(step - 1);
    expect(verifyCode(secret, codeAt(secret, step + 1), now, null)).toBe(step + 1);
    expect(verifyCode(secret, codeAt(secret, step + 2), now, null)).toBeNull();
    expect(verifyCode(secret, codeAt(secret, step - 2), now, null)).toBeNull();
    expect(verifyCode(secret, "081804", now, step)).toBeNull();
    expect(verifyCode(secret, "abcdef", now, null)).toBeNull();
    expect(verifyCode(secret, "", now, null)).toBeNull();
  });

  it("makes strong secrets and recovery codes", () => {
    expect(base32Decode(newSecret())).toHaveLength(20);
    const codes = newRecoveryCodes();
    expect(new Set(codes).size).toBe(10);
    for (const c of codes) expect(c).toMatch(/^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$/);
    expect(hashRecoveryCode("ABCD-efgh-2345")).toBe(hashRecoveryCode("abcdefgh2345"));
    expect(otpauthUri("ABC", "sneha")).toBe("otpauth://totp/Outpost%3Asneha?secret=ABC&issuer=Outpost&algorithm=SHA1&digits=6&period=30");
  });
});

describe("permission modes in conversations", () => {
  const setup = (maxMode: "ask" | "risky" | "auto" = "auto") => {
    const store = new Store(new Database(":memory:"), { configModel: "small", maxRetentionDays: 30 });
    const ws = store.workspaces.create({ name: "W", path: "/w", mode: "write", writeExtensions: null, maxMode });
    const audit = { record: () => {} } as unknown as AuditService;
    const svc = new ConversationsService({ approvalSeconds: 60 } as ServerConfig, store, audit);
    return { store, ws, svc };
  };

  it("keeps the same mode names as the agent package", () => {
    expect([...SHARED_MODES]).toEqual([...AGENT_MODES]);
  });

  it("starts new conversations in the default, lowered to the workspace's limit", () => {
    const { svc } = setup("ask");
    expect(svc.newMode("ask")).toEqual({ mode: "ask", autoUntil: null, autoReturn: null });
    expect(svc.newMode("ask", "auto", 15)).toMatchObject({ error: expect.stringContaining("doesn't allow") });
    expect(svc.newMode("auto", "auto")).toMatchObject({ error: expect.stringContaining("how long") });
  });

  it("ends Auto when its time is up, back to the mode before it", () => {
    const { store, ws, svc } = setup();
    const owner = store.users.create("meena", "x", "user").id;
    const conv = svc.create(owner, ws.id, "small", { mode: "ask", autoUntil: null, autoReturn: null });
    const sent: any[] = [];
    conv.attach({ send: (m) => sent.push(m) });
    expect(svc.setMode(conv, "auto", "auto", 15, "u")).toBeNull();
    expect(conv.meta).toMatchObject({ mode: "auto", autoReturn: "ask" });
    expect(svc.effectiveMode(conv, "auto")).toBe("auto");
    // Time's up.
    conv.meta = { ...conv.meta, autoUntil: new Date(Date.now() - 1000).toISOString() };
    store.conversations.setMode(conv.id, { mode: "auto", autoUntil: conv.meta.autoUntil, autoReturn: "ask" });
    expect(svc.effectiveMode(conv, "auto")).toBe("ask");
    expect(store.conversations.get(conv.id)).toMatchObject({ mode: "ask", autoUntil: null, autoReturn: null });
    expect(sent.at(-1)).toMatchObject({ type: "step", step: { kind: "mode", text: expect.stringContaining("Auto ended") } });
  });
});

describe("private CA", () => {
  const make = (over: Record<string, unknown> = {}) => {
    const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-ca-"));
    return { caDir, ca: new CaService({ caDir, agentHostname: "gw.example.com", agentCertHours: 24, ...over } as any) };
  };
  const pub = () => {
    const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
    return { kp, pem: kp.publicKey.export({ type: "spki", format: "pem" }) as string };
  };

  it("creates its key once, readable only by this user, and keeps it across starts", () => {
    const { caDir, ca } = make();
    const again = new CaService({ caDir, agentHostname: "gw.example.com", agentCertHours: 24 } as any);
    expect(again.fingerprint).toBe(ca.fingerprint);
    expect(new X509Certificate(ca.caPem).ca).toBe(true);
    if (process.platform !== "win32") expect(fs.statSync(path.join(caDir, "ca.key")).mode & 0o077).toBe(0);
  });

  it("issues the listener a certificate for the agents' address, and agents client certificates for their own keys", () => {
    const { ca } = make();
    const caCert = new X509Certificate(ca.caPem);
    const server = new X509Certificate(ca.serverIdentity().cert.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n");
    expect(server.checkIssued(caCert) && server.verify(caCert.publicKey)).toBe(true);
    expect(server.checkHost("gw.example.com")).toBe("gw.example.com");
    expect(server.checkIP("127.0.0.1")).toBe("127.0.0.1");
    expect(server.ca).toBe(false);
    // Reused while fresh; a different address makes a new one.
    expect(ca.serverIdentity().cert).toBe(ca.serverIdentity().cert);

    const { pem } = pub();
    const issued = ca.issueAgent("agent-1", pem);
    const client = new X509Certificate(issued.pem);
    expect(client.subject).toContain("agent-1");
    expect(client.verify(caCert.publicKey) && !client.ca).toBe(true);
    expect(client.serialNumber.toUpperCase()).toBe(issued.serial);
    expect(Math.abs(issued.notAfter.getTime() - Date.now() - 24 * 3600_000)).toBeLessThan(5_000);
    expect(ca.issueAgent("agent-1", pem).serial).not.toBe(issued.serial);
    // Only P-256 keys.
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }) as string;
    expect(() => ca.issueAgent("agent-1", rsa)).toThrow(/P-256/);
  });

  it("mutual TLS works with its certificates, and refuses a client from another CA", async () => {
    const { ca } = make({ agentHostname: "localhost" });
    const id = ca.serverIdentity();
    const agent = pub();
    const mine = ca.issueAgent("agent-1", agent.pem);
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const foreign = issue({
      subject: "agent-1",
      publicKey: agent.kp.publicKey,
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + 3600_000),
      issuer: { name: "Outpost private CA", key: other.privateKey, publicKey: other.publicKey },
      kind: "client",
    });
    const server = tls.createServer({ key: id.key, cert: id.cert, ca: [ca.caPem], requestCert: true, rejectUnauthorized: false, minVersion: "TLSv1.3" }, (s) => {
      s.end(s.authorized ? "yes" : "no");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as any).port;
    const talk = (cert: string) =>
      new Promise<string>((resolve, reject) => {
        const s = tls.connect({ port, host: "127.0.0.1", servername: "localhost", ca: [ca.caPem], key: agent.kp.privateKey.export({ type: "pkcs8", format: "pem" }), cert }, () => undefined);
        let got = "";
        s.on("data", (d) => (got += d));
        s.on("end", () => resolve(got));
        s.on("error", reject);
      });
    expect(await talk(mine.pem)).toBe("yes");
    expect(await talk(foreign.pem)).toBe("no"); // same name, wrong CA
    server.close();
  });

  it("enrolment codes round-trip and refuse anything else", () => {
    const e = { url: "wss://gw.example.com:3001/agent", code: "x".repeat(32), ca: Array(32).fill("AB").join(":") };
    // Codes from before the sealed link carry no mode: they mean tls.
    expect(decodeEnrolment(encodeEnrolment(e))).toEqual({ ...e, mode: "tls" });
    expect(decodeEnrolment(encodeEnrolment({ ...e, mode: "sealed" }))).toEqual({ ...e, mode: "sealed" });
    expect(decodeEnrolment("outpost1.bm90IGpzb24")).toBeNull();
    expect(decodeEnrolment(encodeEnrolment({ ...e, url: "ws://plain/agent" }))).toBeNull();
    // Plain ws:// only to this machine, and only for the sealed link (which is secured inside).
    expect(decodeEnrolment(encodeEnrolment({ ...e, url: "ws://localhost:3000/agent", mode: "sealed" }))).toMatchObject({ mode: "sealed" });
    expect(decodeEnrolment(encodeEnrolment({ ...e, url: "ws://localhost:3000/agent" }))).toBeNull();
    expect(decodeEnrolment(encodeEnrolment({ ...e, url: "ws://plain/agent", mode: "sealed" }))).toBeNull();
    expect(decodeEnrolment(encodeEnrolment({ ...e, ca: "AB" }))).toBeNull();
    expect(decodeEnrolment("hello")).toBeNull();
  });
});

describe("enrolled servers", () => {
  it("codes are used once and expire; enrolling a server revokes the other; renewal keeps the old certificate until the new is seen", () => {
    const store = memoryStore();
    const repo = store.agents;
    const a = repo.createPending("one", 30);
    expect(a.agent.status).toBe("pending");
    expect(store.database.db.prepare("SELECT code_hash FROM enrol_codes").get()).not.toMatchObject({ code_hash: a.code }); // only the hash
    expect(repo.takeCode("not a code at all, really")).toBeNull();
    expect(repo.takeCode(a.code)!.id).toBe(a.agent.id);
    expect(repo.takeCode(a.code)).toBeNull(); // once
    repo.activate(a.agent.id, "AA01", new Date(Date.now() + 3600_000));
    expect(repo.bySerial("AA01")!.id).toBe(a.agent.id);

    // Renewed: both work until the new one is used.
    repo.renewed(a.agent.id, "AA02", new Date(Date.now() + 7200_000));
    expect(repo.bySerial("AA01")!.id).toBe(a.agent.id);
    expect(repo.bySerial("AA02")!.id).toBe(a.agent.id);
    repo.seen(a.agent.id, "AA02");
    expect(repo.bySerial("AA01")).toBeNull();

    // A second server: the first is revoked.
    const b = repo.createPending("two", 30);
    repo.takeCode(b.code);
    expect(repo.activate(b.agent.id, "BB01", new Date(Date.now() + 3600_000))).toEqual([a.agent.id]);
    expect(repo.bySerial("AA02")).toBeNull();
    expect(repo.byId(a.agent.id)!.status).toBe("revoked");
    expect(repo.revoke(b.agent.id)).toBe(true);
    expect(repo.bySerial("BB01")).toBeNull();
    expect(repo.activeCount()).toBe(0);

    // Expired codes don't work, and their servers are forgotten.
    const c = repo.createPending("three", -1);
    expect(repo.takeCode(c.code)).toBeNull();
    repo.dropExpiredPending();
    expect(repo.byId(c.agent.id)).toBeNull();
  });
});

describe("link sessions (numbered messages)", () => {
  it("delivers each message once, in order, and resends what wasn't acknowledged after a drop", () => {
    const a = new LinkPeer<string>();
    const b = new LinkPeer<string>();
    const got: string[] = [];
    const deliver = (f: { seq: number; ack: number; msg: string }) => {
      if (b.receive(f.seq, f.ack)) got.push(f.msg);
    };
    deliver(a.send("one"));
    const lost = a.send("two"); // the link drops before it arrives
    const lost2 = a.send("three");
    expect(lost.seq).toBe(2);
    a.acknowledge(b.received);
    expect(a.unacked).toBe(2);
    // Reconnected: b says it has 1, a resends 2 and 3; a repeat of 1 is ignored.
    const again = a.resume(b.received)!;
    expect(again.map((f) => f.msg)).toEqual(["two", "three"]);
    deliver({ seq: 1, ack: 0, msg: "one" });
    for (const f of again) deliver(f);
    deliver(lost2); // late duplicate
    expect(got).toEqual(["one", "two", "three"]);
    a.acknowledge(b.received);
    expect(a.unacked).toBe(0);
  });

  it("refuses gaps and impossible acknowledgements, and gives up resuming when too much piled up", () => {
    const a = new LinkPeer<string>();
    expect(() => a.receive(2, 0)).toThrow(/lost/);
    expect(() => a.acknowledge(5)).toThrow(/only 0/);
    expect(a.resume(3)).toBeNull(); // claims more than was sent
    const small = new LinkPeer<string>({ maxFrames: 2, maxBytes: 1_000 });
    small.send("x");
    small.send("y");
    expect(small.overflowed).toBe(false);
    small.send("z");
    expect(small.overflowed).toBe(true);
    expect(small.resume(0)).toBeNull();
  });
});

describe("the one-line agent install", () => {
  const make = (origin = "https://outpost.example.com") => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-bundles-"));
    const cfg = { publicOrigin: origin, bundleDir: dir, installScript: path.resolve("..", "..", "deploy", "install-agent.sh"), installScriptWindows: path.resolve("..", "..", "deploy", "install-agent.ps1") } as ServerConfig;
    return { dir, bundles: new BundlesService(cfg) };
  };
  const sha = "a".repeat(64);

  it("offers nothing until bundles are built, then writes its address and each bundle's SHA-256 into the script", () => {
    const { dir, bundles } = make();
    expect(bundles.manifest()).toBeNull();
    expect(bundles.script()).toBeNull();
    fs.writeFileSync(
      path.join(dir, "manifest.json"),
      JSON.stringify({
        version: "0.5.0",
        node: "26.13.1",
        bundles: {
          x64: { file: "outpost-agent-0.5.0-linux-x64.tar.gz", sha256: sha, size: 10 },
          "darwin-arm64": { file: "outpost-agent-0.5.0-darwin-arm64.tar.gz", sha256: sha, size: 10 },
          "win-x64": { file: "outpost-agent-0.5.0-win-x64.zip", sha256: sha, size: 10 },
        },
      }),
    );
    const text = bundles.script()!;
    expect(text).toContain('GATEWAY="https://outpost.example.com"');
    expect(text).toContain(`SHA_X64="${sha}"`);
    expect(text).toContain('SHA_ARM64=""');
    expect(text).not.toMatch(/@(GATEWAY|VERSION|FILE_X64|SHA_X64|FILE_ARM64|SHA_ARM64)@/);
    expect(text).toContain(`SHA_MAC_ARM64="${sha}"`);
    const windows = bundles.script("windows")!;
    expect(windows).toContain("$Gateway = 'https://outpost.example.com'");
    expect(windows).toContain(`File = 'outpost-agent-0.5.0-win-x64.zip'; Sha = '${sha}'`);
    expect(windows).not.toMatch(/@[A-Z0-9_]+@/);
    expect(windows.trimEnd().endsWith("\nInstall-OutpostAgent")).toBe(true);
    // Windows PowerShell reads a script without a BOM as the local code page: plain ASCII only.
    expect(/^[\x00-\x7f]*$/.test(windows)).toBe(true);
    expect(bundles.commandWindows("outpost1.abc_-")).toBe("[Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((Invoke-RestMethod https://outpost.example.com/install-agent.ps1))) -Code outpost1.abc_-");
    // The whole script runs only once it has all arrived.
    expect(text.trimEnd().endsWith('main "$@"')).toBe(true);
    expect(bundles.command("outpost1.abc_-")).toBe('sudo bash -c "$(curl -fsSL https://outpost.example.com/install-agent.sh)" install-agent --code outpost1.abc_-');
  });

  it("refuses a manifest with odd names or hashes, and an address that could break out of the script", () => {
    const { dir, bundles } = make();
    fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify({ version: "0.5.0", node: "x", bundles: { x64: { file: "../../etc/passwd", sha256: sha, size: 1 } } }));
    expect(bundles.manifest()).toBeNull();
    const odd = make('https://x.example.com"; rm -rf / #');
    fs.writeFileSync(path.join(odd.dir, "manifest.json"), JSON.stringify({ version: "0.5.0", node: "x", bundles: {} }));
    expect(() => odd.bundles.script()).toThrow(/can't use/);
  });
});

describe("the AI, called by the gateway for the agents", () => {
  const task = { agent: "a1", taskId: "t1", user: "ana", conversationId: "c1", workspaceId: 1, model: "small" };
  const body = { model: "small", input: [{ role: "user" as const, content: "hi" }] };
  const make = (cfg: Partial<ServerConfig>) => {
    const audit = { record: vi.fn() } as unknown as AuditService & { record: ReturnType<typeof vi.fn> };
    return { ai: new AiService({ aiUrl: "http://127.0.0.1:1", aiKey: "", aiCallsPerAgent: 2, ...cfg } as ServerConfig, audit), audit };
  };
  /** A fake AI gateway: answers after `delay` ms, and remembers each call's key. */
  const fakeAi = async (delay = 0) => {
    const keys: string[] = [];
    const srv = http.createServer((req, res) => {
      keys.push(String(req.headers.authorization));
      req.resume().on("end", () =>
        setTimeout(() => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ id: "r", model: "small", output_text: "{}", output_json: {}, usage: { input_tokens: 7, output_tokens: 3 } }));
        }, delay),
      );
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    return { url: `http://127.0.0.1:${(srv.address() as { port: number }).port}`, keys, close: () => srv.close() };
  };

  it("without a key it says so, to the browser and to each call", async () => {
    const { ai } = make({});
    await ai.check();
    expect(ai.status).toMatchObject({ usable: false, reason: NO_AI_KEY });
    const replies: unknown[] = [];
    await ai.call("1", body, task, (m) => replies.push(m));
    expect(replies).toEqual([{ type: "ai_result", id: "1", ok: false, error: { status: 503, code: "no_ai_key", message: NO_AI_KEY } }]);
  });

  it("calls the AI with its own key for the task's model only, audits tokens, and caps calls per server", async () => {
    const fake = await fakeAi(150);
    try {
      const { ai, audit } = make({ aiUrl: fake.url, aiKey: "air_gateway_only" });
      const replies: any[] = [];
      const reply = (m: any) => replies.push(m);
      // Another model than the task's: refused before any call.
      await ai.call("m", { ...body, model: "high" }, task, reply);
      expect(replies.pop()).toMatchObject({ ok: false, error: { code: "refused_argument" } });
      const first = [ai.call("1", body, task, reply), ai.call("2", body, task, reply)];
      await ai.call("3", body, task, reply); // a third at once: refused
      expect(replies.pop()).toMatchObject({ id: "3", ok: false, error: { status: 429 } });
      await Promise.all(first);
      expect(replies.map((r) => [r.id, r.ok])).toEqual([["1", true], ["2", true]]);
      expect(fake.keys).toEqual(["Bearer air_gateway_only", "Bearer air_gateway_only"]);
      expect(audit.record).toHaveBeenCalledWith("ai_call", expect.objectContaining({ agent: "a1", task: "t1", user: "ana", model: "small", input: 7, output: 3 }));
      // A cancelled call sends nothing back; the end of a session cancels that server's calls.
      const late: any[] = [];
      const p = ai.call("4", body, task, (m) => late.push(m));
      ai.cancelAll("a1");
      await p;
      expect(late).toEqual([]);
      expect(ai.inFlight("a1")).toBe(0);
    } finally {
      fake.close();
    }
  });
});
