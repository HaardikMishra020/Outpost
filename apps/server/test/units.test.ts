import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Conversation } from "../src/agent/conversation.js";
import { ConversationsService, DEFAULT_TITLE } from "../src/agent/conversations.service.js";
import { modelChoice } from "../src/agent/models.js";
import { AuthService, readCookie, SESSION_COOKIE } from "../src/auth/auth.service.js";
import { Store } from "../src/db/store.js";
import { hashPassword, verifyPassword } from "../src/auth/password.js";
import { loadConfig } from "../src/config.js";
import { WorkspaceError, WorkspacesService } from "../src/workspaces/workspaces.service.js";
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
    expect(await auth.confirmPassword(r.session, PASSWORD, "1.1.1.1")).toBe(true);
    expect(await auth.confirmPassword(r.session, undefined, "1.1.1.1")).toBe(false);
    for (let i = 0; i < 5; i++) await auth.confirmPassword(r.session, "wrong wrong wrong", "4.4.4.4");
    expect(await auth.confirmPassword(r.session, PASSWORD, "4.4.4.4")).toBe(false); // limited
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

  it("after a restart, open approvals are expired and a running instruction is marked stopped", () => {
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
    expect(again.answer("a1", true)).toBe(false);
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
    meta: { id: "c", userId: 1, title: "t", model: "small", createdAt: "", updatedAt: "", tokens: { input: 0, output: 0, cached: 0 } },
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
    expect(c.answer(id, true)).toBe(true);
    expect(await p).toBe("approved");
    expect(c.answer(id, true)).toBe(false);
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

describe("workspaces", () => {
  const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-ws-")));
  const setup = async (opts: { first?: string | null; roots?: string[]; writeExtensions?: string[] } = {}) => {
    const base = tmp();
    const root = path.join(base, "root");
    fs.mkdirSync(path.join(root, "a", "b"), { recursive: true });
    fs.mkdirSync(path.join(root, ".git"));
    fs.mkdirSync(path.join(base, "outside"));
    fs.writeFileSync(path.join(root, "file.txt"), "x");
    fs.symlinkSync(path.join(base, "outside"), path.join(root, "link-out"), "junction");
    const store = memoryStore();
    const cfg = {
      workspaceRoots: opts.roots ?? [root],
      firstWorkspace: opts.first === undefined ? root : opts.first,
      mcpFilesystem: false,
      writeExtensions: opts.writeExtensions ?? ["md", "txt"],
    } as any;
    const svc = new WorkspacesService(cfg, store);
    await svc.onModuleInit();
    return { base, root, store, svc };
  };
  const refusal = async (p: Promise<unknown>) => {
    const err = await p.catch((e) => e);
    expect(err).toBeInstanceOf(WorkspaceError);
    return (err as WorkspaceError).message;
  };

  it("creates the first workspace from OUTPOST_ALLOWED_ROOT and gives it the older conversations", async () => {
    const store = memoryStore();
    const owner = store.users.credentials("sneha")!.user.id;
    // A conversation from before workspaces existed.
    store.database.db.prepare("INSERT INTO conversations (id, user_id, title, model, created_at, updated_at) VALUES ('old', ?, 't', 'small', 'x', 'x')").run(owner);
    const base = tmp();
    const svc = new WorkspacesService({ workspaceRoots: [base], firstWorkspace: base, mcpFilesystem: false, writeExtensions: [] } as any, store);
    await svc.onModuleInit();
    const [w] = store.workspaces.list();
    expect(w).toMatchObject({ name: path.basename(base), path: base, mode: "write", archived: false });
    expect(store.conversations.get("old")!.workspaceId).toBe(w!.id);
    // A second start does not add another.
    await new WorkspacesService({ workspaceRoots: [base], firstWorkspace: base, mcpFilesystem: false, writeExtensions: [] } as any, store).onModuleInit();
    expect(store.workspaces.count()).toBe(1);
  });

  it("accepts only existing folders inside a root, refusing links out and protected names", async () => {
    const { base, root, svc } = await setup();
    expect(await svc.checkPath(path.join(root, "a", "b"))).toBe(path.join(root, "a", "b"));
    expect(await svc.checkPath(root)).toBe(root);
    expect(await refusal(svc.checkPath(path.join(base, "outside")))).toMatch(/not inside a workspace root/);
    expect(await refusal(svc.checkPath(path.join(root, "link-out")))).toMatch(/not inside a workspace root/);
    expect(await refusal(svc.checkPath(path.join(root, "a", "..", "..", "outside")))).toMatch(/not inside/);
    expect(await refusal(svc.checkPath(path.join(root, ".git")))).toMatch(/protected/);
    expect(await refusal(svc.checkPath(path.join(root, "missing")))).toMatch(/does not exist/);
    expect(await refusal(svc.checkPath(path.join(root, "file.txt")))).toMatch(/not a folder/);
    expect(await refusal(svc.checkPath("a/b"))).toMatch(/full path/);
    expect(await refusal(svc.checkPath(path.parse(root).root))).toMatch(/root/);
  });

  it("keeps names and folders unique and file types within the server's list", async () => {
    const { root, svc } = await setup();
    const name = path.basename(root);
    expect(await refusal(svc.create({ name: "Again", path: root, mode: "write", writeExtensions: null }))).toMatch(/already a workspace/);
    expect(await refusal(svc.create({ name, path: path.join(root, "a"), mode: "write", writeExtensions: null }))).toMatch(/name/);
    expect(await refusal(svc.create({ name: "bad/name", path: path.join(root, "a"), mode: "write", writeExtensions: null }))).toMatch(/letters/);
    expect(await refusal(svc.create({ name: "A", path: path.join(root, "a"), mode: "write", writeExtensions: ["md", "exe"] }))).toMatch(/exe/);
    const a = await svc.create({ name: "A", path: path.join(root, "a"), mode: "write", writeExtensions: [".MD"] });
    expect(a.writeExtensions).toEqual(["md"]);
    expect(() => svc.update(a.id, { name: name })).toThrow(/name/);
  });

  it("read-only workspaces get no tools that write; changes apply to the next instruction", async () => {
    const { root, svc } = await setup();
    const a = await svc.create({ name: "A", path: path.join(root, "a"), mode: "read", writeExtensions: null });
    const rt = await svc.acquire(a.id);
    expect(rt.tools.length).toBeGreaterThan(0);
    expect(rt.tools.some((t) => t.writes)).toBe(false);
    expect(rt.guard.root).toBe(path.join(root, "a"));
    svc.release(rt);

    svc.update(a.id, { mode: "write" });
    const rt2 = await svc.acquire(a.id);
    expect(rt2.tools.some((t) => t.writes)).toBe(true);
    svc.release(rt2);

    svc.update(a.id, { archived: true });
    expect(await refusal(svc.acquire(a.id))).toMatch(/archived/);
    expect(await svc.pickForNew(a.id)).toBeNull();
    expect((await svc.pickForNew())!.name).toBe(path.basename(root));
    expect((await svc.infos()).find((w) => w.id === a.id)).toEqual({ id: a.id, name: "A", mode: "write", archived: true, available: false });
  });

  it("a workspace whose root was removed from the config is unavailable", async () => {
    const { root, store } = await setup();
    const other = tmp();
    const svc = new WorkspacesService({ workspaceRoots: [other], firstWorkspace: null, mcpFilesystem: false, writeExtensions: [] } as any, store);
    await svc.onModuleInit();
    const [info] = await svc.infos();
    expect(info).toMatchObject({ name: path.basename(root), available: false });
    expect(await svc.pickForNew()).toBeNull();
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
  it("uses the workspace roots, falling back to the allowed folder, and keeps the database out of them", () => {
    const roots = [path.join(os.tmpdir(), "r1"), path.join(os.tmpdir(), "r2")];
    expect(loadConfig(base).workspaceRoots).toEqual([path.join(os.tmpdir(), "sandbox")]);
    const cfg = loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(",") });
    expect(cfg.workspaceRoots).toEqual(roots);
    expect(cfg.firstWorkspace).toBe(path.join(os.tmpdir(), "sandbox"));
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: roots.join(","), OUTPOST_DB: path.join(roots[1]!, "x.db") })).toThrow(/outside/);
    expect(() => loadConfig({ ...base, OUTPOST_WORKSPACE_ROOTS: "relative/path" })).toThrow(/absolute/);
    const { OUTPOST_ALLOWED_ROOT: _r, ...noRoot } = base;
    expect(() => loadConfig(noRoot)).toThrow(/OUTPOST_WORKSPACE_ROOTS/);
    expect(loadConfig({ ...noRoot, OUTPOST_WORKSPACE_ROOTS: roots[0] }).firstWorkspace).toBeNull();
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
