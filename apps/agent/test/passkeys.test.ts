import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AuditService } from "../src/audit.service.js";
import { loadConfig, type AgentConfig } from "../src/config.js";
import { Database } from "../src/db/database.js";
import { AgentStore } from "../src/db/store.js";
import { PasskeysService } from "../src/passkeys.service.js";
import { verifyAssertion, WebAuthnError } from "../src/webauthn.js";
import { FakePasskey } from "./fake-passkey.js";

const ORIGIN = "http://localhost:3000";
const origins = [ORIGIN];

describe("passkey signatures (WebAuthn)", () => {
  for (const alg of [-7, -8, -257] as const) {
    it(`accepts a valid signature (alg ${alg}) and nothing else`, () => {
      const pk = new FakePasskey(alg);
      const key = { publicKey: pk.spki, alg, signCount: 0 };
      const challenge = randomBytes(32);
      const c = challenge.toString("base64url");
      expect(verifyAssertion(pk.sign(c), key, { challenge, origins })).toBe(0);

      const refused = (a: ReturnType<FakePasskey["sign"]>, why: RegExp) => expect(() => verifyAssertion(a, key, { challenge, origins })).toThrow(why);
      refused(pk.sign(randomBytes(32).toString("base64url")), /different request/);
      refused(pk.sign(c, { origin: "https://evil.example" }), /doesn't accept/);
      refused(pk.sign(c, { rpId: "evil.example" }), /different site/);
      refused(pk.sign(c, { flags: 0x01 }), /did not verify the person/);
      refused(pk.sign(c, { flags: 0x04 }), /present/);
      refused(pk.sign(c, { type: "webauthn.create" }), /not a passkey signature/);
      refused(pk.sign(c, { crossOrigin: true }), /another site's frame/);
      // Someone else's key, or a changed signature.
      const other = new FakePasskey(alg);
      refused(other.sign(c), /not valid/);
      const a = pk.sign(c);
      const sig = Buffer.from(a.signature, "base64url");
      sig[sig.length - 1]! ^= 1;
      refused({ ...a, signature: sig.toString("base64url") }, /not valid/);
    });
  }

  it("refuses a counter that goes backwards (a copied authenticator)", () => {
    const pk = new FakePasskey();
    const challenge = randomBytes(32);
    const c = challenge.toString("base64url");
    expect(verifyAssertion(pk.sign(c, { counter: 5 }), { publicKey: pk.spki, alg: -7, signCount: 4 }, { challenge, origins })).toBe(5);
    expect(() => verifyAssertion(pk.sign(c, { counter: 5 }), { publicKey: pk.spki, alg: -7, signCount: 5 }, { challenge, origins })).toThrow(WebAuthnError);
    expect(() => verifyAssertion(pk.sign(c, { counter: 0 }), { publicKey: pk.spki, alg: -7, signCount: 7 }, { challenge, origins })).toThrow(/backwards/);
  });
});

describe("trusted passkeys", () => {
  const make = (over: Partial<AgentConfig> = {}) => {
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-passkeys-")));
    const cfg = {
      ...loadConfig({ AI_GATEWAY_KEY: "air_x", OUTPOST_ALLOWED_ROOT: path.join(dir, "sandbox"), OUTPOST_AGENT_DB: ":memory:" }),
      auditLog: path.join(dir, "audit.jsonl"),
      signedApprovals: true, // these test the passkey path; servers turn it on with OUTPOST_SIGNED_APPROVALS=required
      ...over,
    } as AgentConfig;
    const store = new AgentStore(new Database(":memory:"));
    return { cfg, store, svc: new PasskeysService(cfg, store, new AuditService(cfg as any)), audit: () => fs.readFileSync(cfg.auditLog, "utf8") };
  };

  it("adds a passkey only with a one-time code for that user, never sent itself; too many wrong tries cancel the codes", () => {
    const { store, svc, audit } = make();
    const pk = new FakePasskey();
    expect(() => svc.add({ user: "ana", ...pk.registration("ana", "Laptop", "AAAA-BBBB-CCCC") })).toThrow(/wrong, used or expired/);
    const code = store.passkeys.createCode("ana", 15);
    expect(code).toMatch(/^[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}$/);
    // Someone else's code, or a swapped key, doesn't match the proof.
    expect(() => svc.add({ user: "bob", ...pk.registration("bob", "Laptop", code) })).toThrow(/wrong/);
    const swapped = new FakePasskey();
    expect(() => svc.add({ user: "ana", ...pk.registration("ana", "Laptop", code), publicKey: swapped.spki })).toThrow(/wrong/);
    // Typed in lower case with spaces: still the same code.
    const added = svc.add({ user: "ana", ...pk.registration("ana", "Laptop", code.toLowerCase().replace(/-/g, " ")) });
    expect(added.name).toBe("Laptop");
    expect(svc.credentials("ana")).toEqual([pk.id]);
    expect(() => svc.add({ user: "ana", ...new FakePasskey().registration("ana", "Again", code) })).toThrow(/wrong, used/);
    expect(audit()).toContain("passkey_added");
    expect(audit()).not.toContain(code);

    // One wrong try already counted (the used code just above); four more cancel every code.
    store.passkeys.createCode("ana", 15);
    for (let i = 0; i < 3; i++) expect(() => svc.add({ user: "ana", ...new FakePasskey().registration("ana", "x", "2222-2222-2222") })).toThrow(/wrong/);
    expect(() => svc.add({ user: "ana", ...new FakePasskey().registration("ana", "x", "2222-2222-2222") })).toThrow(/Too many/);
    expect(store.passkeys.codesFor("ana")).toEqual([]);

    // Only matching key types; expired codes don't work.
    const late = store.passkeys.createCode("ana", -1);
    expect(() => svc.add({ user: "ana", ...new FakePasskey().registration("ana", "x", late) })).toThrow(/wrong/);
    const code2 = store.passkeys.createCode("ana", 15);
    expect(() => svc.add({ user: "ana", ...new FakePasskey(-8).registration("ana", "x", code2), alg: -7 })).toThrow(/does not match/);
  });

  it("checks signatures against the user's own passkeys, and grants Auto per user and workspace for a while", () => {
    const { store, svc } = make();
    const pk = new FakePasskey();
    svc.add({ user: "ana", ...pk.registration("ana", "Laptop", store.passkeys.createCode("ana", 15)) });
    const challenge = svc.newChallenge();
    expect(svc.check("ana", challenge, pk.sign(challenge.toString("base64url"))).id).toBe(pk.id);
    expect(() => svc.check("bob", challenge, pk.sign(challenge.toString("base64url")))).toThrow(/not trusted/);

    expect(svc.autoAllowedUntil("ana", 1)).toBeNull();
    const c = svc.autoChallenge("ana", 1, 15);
    expect(c.credentials).toEqual([pk.id]);
    expect(() => svc.grantAuto("ana", 1, 30, c.challenge, pk.sign(c.challenge))).toThrow(/expired/); // asked for 15
    const c2 = svc.autoChallenge("ana", 1, 15);
    const until = svc.grantAuto("ana", 1, 15, c2.challenge, pk.sign(c2.challenge));
    expect(until.getTime() - Date.now()).toBeGreaterThan(14 * 60_000);
    expect(() => svc.grantAuto("ana", 1, 15, c2.challenge, pk.sign(c2.challenge))).toThrow(/expired/); // once
    expect(svc.autoAllowedUntil("ana", 1)).toEqual(until);
    expect(svc.autoAllowedUntil("ana", 2)).toBeNull();
    expect(svc.autoAllowedUntil("bob", 1)).toBeNull();
    // Removing the passkey ends what it granted.
    expect(svc.remove("bob", pk.id)).toBe(false);
    expect(svc.remove("ana", pk.id)).toBe(true);
    expect(svc.autoAllowedUntil("ana", 1)).toBeNull();
  });

  it("with signing off, Auto needs no grant", () => {
    const { svc } = make({ signedApprovals: false });
    expect(svc.required).toBe(false);
    expect(svc.autoAllowedUntil("ana", 1)).toBe("unlimited");
  });

  it("settings: approvals are a click by default, passkeys when required; origins must be https or localhost", () => {
    const env = { AI_GATEWAY_KEY: "air_x", OUTPOST_ALLOWED_ROOT: path.join(os.tmpdir(), "x") };
    expect(loadConfig(env)).toMatchObject({ signedApprovals: false, approvalOrigins: ["http://localhost:3000"] });
    expect(loadConfig({ ...env, OUTPOST_SIGNED_APPROVALS: "required" }).signedApprovals).toBe(true);
    expect(loadConfig({ ...env, OUTPOST_SIGNED_APPROVALS: "off" }).signedApprovals).toBe(false);
    expect(() => loadConfig({ ...env, OUTPOST_SIGNED_APPROVALS: "maybe" })).toThrow();
    expect(loadConfig({ ...env, OUTPOST_APPROVAL_ORIGINS: "https://outpost.example.com/, http://localhost:3000" }).approvalOrigins).toEqual([
      "https://outpost.example.com",
      "http://localhost:3000",
    ]);
    expect(() => loadConfig({ ...env, OUTPOST_APPROVAL_ORIGINS: "http://outpost.example.com" })).toThrow(/https/);
    expect(() => loadConfig({ ...env, OUTPOST_APPROVAL_ORIGINS: "https://outpost.example.com/app" })).toThrow(/not an origin/);
  });
});
