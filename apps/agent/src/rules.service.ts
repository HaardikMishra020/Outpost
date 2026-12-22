/**
 * The admins' allow / ask / deny rules (step 8), kept and checked here on the
 * server. The gateway lets only admins change them; this agent adds its own
 * check: a change that loosens anything (adding an allow rule, removing a deny
 * or ask rule) runs only with a signature from a passkey this server trusts,
 * as Auto does. A gateway taken over can tighten the rules, never loosen them.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { Injectable, Logger } from "@nestjs/common";
import { RuleSet, checkRule, ruleText, type RuleInput } from "@outpost/agent";
import type { PasskeyAssertion } from "@outpost/shared";
import { AuditService } from "./audit.service.js";
import type { StoredRule } from "./db/rules.js";
import { AgentStore } from "./db/store.js";
import { PasskeysService } from "./passkeys.service.js";
import { WebAuthnError } from "./webauthn.js";

export type RuleChange = { op: "add"; rule: RuleInput } | { op: "remove"; id: string };

/** A refusal with a message for the admin. */
export class RuleError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
  }
}

const CHALLENGE_MS = 5 * 60_000;

@Injectable()
export class RulesService {
  private readonly logger = new Logger("Rules");
  private current: RuleSet;
  private readonly listeners = new Set<() => void>();
  private readonly challenges = new Map<string, { user: string; change: string; expires: number }>();

  constructor(
    private readonly store: AgentStore,
    private readonly passkeys: PasskeysService,
    private readonly audit: AuditService,
  ) {
    this.current = new RuleSet(this.store.rules.list());
    this.logger.log(`${this.current.rules.length} rule${this.current.rules.length === 1 ? "" : "s"}: ${this.current.rules.map(ruleText).join("; ") || "none"}`);
  }

  /** The rules in force now. */
  get set(): RuleSet {
    return this.current;
  }

  list(): StoredRule[] {
    return this.store.rules.list();
  }

  /** Called after every change (the workspaces rebuild their guards). */
  onChange(fn: () => void) {
    this.listeners.add(fn);
  }

  /** Whether this change needs a passkey's signature: it would let more run without asking. */
  loosens(change: RuleChange): boolean {
    if (change.op === "add") return change.rule.effect === "allow";
    const r = this.store.rules.get(change.id);
    return !!r && r.effect !== "allow";
  }

  /** Checks a change before anything is signed; returns it cleaned. */
  private validate(change: RuleChange): RuleChange {
    if (change.op === "add") {
      let rule: RuleInput;
      try {
        rule = checkRule(change.rule);
      } catch (err) {
        throw new RuleError(400, (err as Error).message);
      }
      if (this.store.rules.find(rule)) throw new RuleError(409, "That rule is already there.");
      return { op: "add", rule };
    }
    if (!this.store.rules.get(change.id)) throw new RuleError(404, "No such rule.");
    return change;
  }

  /** What a loosening change must be signed with; { required: false } when no signature is needed. */
  challenge(user: string, change: RuleChange) {
    const clean = this.validate(change);
    if (!this.passkeys.required || !this.loosens(clean)) return { required: false as const };
    const now = Date.now();
    for (const [k, v] of this.challenges) if (v.expires <= now) this.challenges.delete(k);
    if (this.challenges.size > 1_000) throw new RuleError(409, "Too many open requests. Try again shortly.");
    const challenge = randomBytes(32).toString("base64url");
    this.challenges.set(challenge, { user, change: JSON.stringify(clean), expires: now + CHALLENGE_MS });
    return { required: true as const, challenge, credentials: this.passkeys.credentials(user) };
  }

  /** Make the change: loosening ones only with the signature over the challenge made for exactly this change. */
  apply(user: string, change: RuleChange, signed?: { challenge: string; assertion: PasskeyAssertion }): StoredRule[] {
    const clean = this.validate(change);
    let passkeyId: string | null = null;
    if (this.passkeys.required && this.loosens(clean)) {
      if (!signed) throw new RuleError(403, "Loosening a rule needs your passkey on this server.");
      const c = this.challenges.get(signed.challenge);
      if (!c || c.expires <= Date.now() || c.user !== user || c.change !== JSON.stringify(clean)) {
        throw new RuleError(403, "That request expired or does not match. Try again.");
      }
      this.challenges.delete(signed.challenge);
      try {
        passkeyId = this.passkeys.check(user, Buffer.from(signed.challenge, "base64url"), signed.assertion).id;
      } catch (err) {
        if (err instanceof WebAuthnError) {
          this.audit.record("signature_refused", { user, rules: clean, reason: err.message });
          throw new RuleError(403, err.message);
        }
        throw err;
      }
    }
    if (clean.op === "add") {
      const r = this.store.rules.add(randomUUID(), clean.rule, user, passkeyId);
      this.audit.record("rule_added", { user, rule: ruleText(r), passkey: passkeyId });
    } else {
      const r = this.store.rules.get(clean.id)!;
      this.store.rules.remove(clean.id);
      this.audit.record("rule_removed", { user, rule: ruleText(r), passkey: passkeyId });
    }
    this.current = new RuleSet(this.store.rules.list());
    for (const fn of this.listeners) fn();
    return this.list();
  }
}
