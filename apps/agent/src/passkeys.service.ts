/**
 * Which passkeys may approve changes on this server, and the checks.
 *
 * With signed approvals on (OUTPOST_SIGNED_APPROVALS=required; off by default), the agent makes a change that
 * waits for approval only when a passkey it trusts for the task's user signed
 * that very request, and runs Auto only while such a passkey's grant lasts.
 * The gateway relays the signatures but can't make them, and can't add a
 * passkey: that needs a one-time code made on this server.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { Inject, Injectable } from "@nestjs/common";
import { passkeyProofText } from "@outpost/shared";
import { AuditService } from "./audit.service.js";
import { CONFIG, type AgentConfig } from "./config.js";
import type { Passkey } from "./db/passkeys.js";
import { AgentStore } from "./db/store.js";
import { checkPublicKey, verifyAssertion, WebAuthnError, type Assertion } from "./webauthn.js";

/** Wrong pairing proofs for a user before their codes are dropped. */
const MAX_PAIR_FAILURES = 5;
/** A challenge for Auto must be used within this time. */
const CHALLENGE_MS = 5 * 60_000;

export type PasskeyView = Pick<Passkey, "id" | "name" | "createdAt" | "lastUsed">;

@Injectable()
export class PasskeysService {
  private readonly pairFailures = new Map<string, number>();
  private readonly autoChallenges = new Map<string, { user: string; workspaceId: number; minutes: number; expires: number }>();

  constructor(
    @Inject(CONFIG) private readonly cfg: AgentConfig,
    private readonly store: AgentStore,
    private readonly audit: AuditService,
  ) {}

  /** Approvals and Auto need a passkey's signature. */
  get required() {
    return this.cfg.signedApprovals;
  }

  list(user: string): PasskeyView[] {
    return this.store.passkeys.list(user).map(({ id, name, createdAt, lastUsed }) => ({ id, name, createdAt, lastUsed }));
  }

  /** The credential ids the browser may offer for this user. */
  credentials(user: string): string[] {
    return this.store.passkeys.list(user).map((p) => p.id);
  }

  newChallenge(): Buffer {
    return randomBytes(32);
  }

  /** The passkey that made this assertion, if it belongs to `user` and signed `challenge`. Throws WebAuthnError. */
  check(user: string, challenge: Buffer, a: Assertion): Passkey {
    const key = this.store.passkeys.byId(a.id);
    if (!key || key.username !== user) throw new WebAuthnError("That passkey is not trusted on this server for you. Add it on the Account page.");
    const count = verifyAssertion(a, key, { challenge, origins: this.cfg.approvalOrigins });
    this.store.passkeys.used(key.id, count);
    return key;
  }

  /** Trust a new passkey for `user`: `proof` is HMAC(one-time code, passkeyProofText(...)), so the gateway never sees the code. */
  add(p: { user: string; id: string; publicKey: string; alg: number; name: string; proof: string }): PasskeyView {
    checkPublicKey(p.publicKey, p.alg);
    if (this.store.passkeys.byId(p.id)) throw new WebAuthnError("That passkey is already added.");
    const text = passkeyProofText(p.user, p.id, p.publicKey, p.alg);
    const given = Buffer.from(p.proof, "base64url");
    const code = this.store.passkeys.codesFor(p.user).find((c) => {
      const want = createHmac("sha256", c).update(text).digest();
      return want.length === given.length && timingSafeEqual(want, given);
    });
    if (!code) {
      const n = (this.pairFailures.get(p.user) ?? 0) + 1;
      this.pairFailures.set(p.user, n);
      this.audit.record("passkey_refused", { user: p.user, name: p.name, failures: n });
      if (n >= MAX_PAIR_FAILURES) {
        this.store.passkeys.dropCodes(p.user);
        this.pairFailures.delete(p.user);
        throw new WebAuthnError("Too many wrong codes, so every code for you was cancelled. Make a new one on the server.");
      }
      throw new WebAuthnError("That code is wrong, used or expired. Make a new one on the server: pnpm passkey-code <username>");
    }
    this.store.passkeys.useCode(code);
    this.pairFailures.delete(p.user);
    const key = this.store.passkeys.add({ id: p.id, username: p.user, name: p.name, publicKey: p.publicKey, alg: p.alg });
    this.audit.record("passkey_added", { user: p.user, passkey: key.id, name: key.name, alg: key.alg });
    return { id: key.id, name: key.name, createdAt: key.createdAt, lastUsed: key.lastUsed };
  }

  remove(user: string, id: string): boolean {
    const key = this.store.passkeys.byId(id);
    if (!key || key.username !== user) return false;
    this.store.passkeys.remove(id);
    this.audit.record("passkey_removed", { user, passkey: id, name: key.name });
    return true;
  }

  /** Something for the person's passkey to sign, to turn on Auto in one workspace for `minutes`. */
  autoChallenge(user: string, workspaceId: number, minutes: number) {
    const now = Date.now();
    for (const [k, v] of this.autoChallenges) if (v.expires <= now) this.autoChallenges.delete(k);
    if (this.autoChallenges.size > 1_000) throw new WebAuthnError("Too many open requests. Try again shortly.");
    const challenge = this.newChallenge().toString("base64url");
    this.autoChallenges.set(challenge, { user, workspaceId, minutes, expires: now + CHALLENGE_MS });
    return { challenge, credentials: this.credentials(user) };
  }

  /** Auto, signed: lasts `minutes` from now in that workspace for that user. */
  grantAuto(user: string, workspaceId: number, minutes: number, challenge: string, a: Assertion): Date {
    const c = this.autoChallenges.get(challenge);
    if (!c || c.expires <= Date.now() || c.user !== user || c.workspaceId !== workspaceId || c.minutes !== minutes) {
      throw new WebAuthnError("That request expired. Pick Auto again.");
    }
    this.autoChallenges.delete(challenge);
    const key = this.check(user, Buffer.from(challenge, "base64url"), a);
    const until = new Date(Date.now() + minutes * 60_000);
    this.store.passkeys.grantAuto(user, workspaceId, until, key.id);
    this.audit.record("auto_granted", { user, workspace: workspaceId, minutes, until: until.toISOString(), passkey: key.id });
    return until;
  }

  /** Until when Auto may run for this user in this workspace; null when it may not. Always allowed with signing off. */
  autoAllowedUntil(user: string, workspaceId: number): Date | "unlimited" | null {
    if (!this.required) return "unlimited";
    return this.store.passkeys.autoUntil(user, workspaceId);
  }
}
