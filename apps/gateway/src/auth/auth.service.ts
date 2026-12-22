/**
 * Login, sessions and roles.
 * Users and roles live in the database; sessions live in memory (a restart
 * logs everyone out). Every validate() reads the user again, so disabling a
 * user or changing a role takes effect on the next request.
 *
 * Two-factor sign-in is optional per user: with it on, sign-in and every admin
 * confirmation also need a code from an authenticator app (or a one-time
 * recovery code). Wrong codes count towards the same limit as wrong passwords.
 */
import { randomBytes } from "node:crypto";
import type { Role } from "@outpost/shared";
import type { UsersRepo } from "../db/users.js";
import { hashPassword, verifyPassword } from "./password.js";
import { hashRecoveryCode, looksLikeRecoveryCode, newRecoveryCodes, newSecret, otpauthUri, verifyCode } from "./totp.js";

export const SESSION_COOKIE = "outpost_session";

export type Session = { token: string; userId: number; user: string; role: Role; expiresAt: number };

const WINDOW_MS = 15 * 60_000;
const MAX_FAILS_PER_IP = 5;
const MAX_FAILS_GLOBAL = 20;
const SETUP_MS = 10 * 60_000;

export type LoginResult = { session: Session } | { codeRequired: true } | { error: string; status: number };
/** How a second factor was given, for the audit log. */
export type FactorUsed = "app" | "recovery";
export type ConfirmResult = { ok: true; factor?: FactorUsed } | { ok: false; reason: "password" | "code" | "limited" };

export const CONFIRM_ERRORS = {
  password: "Your password was not right. Nothing was changed.",
  code: "Your authenticator code was not right, or was already used. Nothing was changed.",
  limited: "Too many attempts. Try again later. Nothing was changed.",
} as const;

export class AuthService {
  private readonly sessions = new Map<string, Session>();
  private readonly failures = new Map<string, number[]>();
  /** 2FA setups started but not yet proven with a code, by user id. Never stored. */
  private readonly setups = new Map<number, { secret: string; expiresAt: number }>();
  /** Compared against when the user does not exist, so timing does not reveal it. */
  private dummyHash?: Promise<string>;

  constructor(
    private readonly users: UsersRepo,
    /** requireTwoFactor: accounts without 2FA can only set it up (the server's choice, OUTPOST_REQUIRE_2FA). */
    private readonly opts: { sessionHours: number; requireTwoFactor?: boolean },
    private readonly now: () => number = Date.now,
  ) {}

  /**
   * Returns a session, a request for the code (password right, 2FA on, no code given), or a reason.
   * Same answer for a wrong user, a wrong password and a disabled user.
   */
  async login(username: string, password: string, ip: string, code?: string): Promise<LoginResult & { factor?: FactorUsed }> {
    if (this.isLimited(ip)) return { error: "Too many attempts. Try again later.", status: 429 };

    const found = this.users.credentials(username);
    this.dummyHash ??= hashPassword(randomBytes(24).toString("base64"));
    // Always run the hash, so timing does not reveal whether the user exists.
    const passOk = await verifyPassword(password, found?.hash ?? (await this.dummyHash));
    if (!found || !passOk || found.user.disabled) {
      this.recordFailure(ip);
      return { error: "Wrong username or password.", status: 401 };
    }
    let factor: FactorUsed | undefined;
    if (found.user.twoFactor) {
      if (!code?.trim()) return { codeRequired: true };
      factor = this.checkSecondFactor(found.user.id, code) ?? undefined;
      if (!factor) {
        this.recordFailure(ip);
        return { error: "That code is not right, or was already used.", status: 401 };
      }
    }
    this.failures.delete(ip);
    const session: Session = {
      token: randomBytes(32).toString("base64url"),
      userId: found.user.id,
      user: found.user.username,
      role: found.user.role,
      expiresAt: this.now() + this.opts.sessionHours * 3_600_000,
    };
    this.sessions.set(session.token, session);
    return { session, factor };
  }

  /**
   * The session for a cookie, or null. With 2FA required, an account that has
   * not set it up gets null here unless `setup` (its 2FA setup, /api/me, logout).
   */
  validate(token: string | undefined, setup = false): Session | null {
    const s = this.check(token);
    if (s && !setup && this.mustSetUpTwoFactor(s)) return null;
    return s;
  }

  /** Whether every account on this server must use 2FA. */
  get twoFactorRequired(): boolean {
    return this.opts.requireTwoFactor === true;
  }

  /** Whether this server requires 2FA and the account has not set it up yet. */
  mustSetUpTwoFactor(session: Session): boolean {
    return this.opts.requireTwoFactor === true && !this.hasTwoFactor(session.userId);
  }

  private check(token: string | undefined): Session | null {
    if (!token) return null;
    const s = this.sessions.get(token);
    if (!s) return null;
    const user = this.users.byId(s.userId);
    if (s.expiresAt <= this.now() || !user || user.disabled) {
      this.sessions.delete(token);
      return null;
    }
    s.role = user.role;
    s.user = user.username;
    return s;
  }

  /**
   * Re-check the signed-in user before an admin change or a 2FA change:
   * the password, and the code too if they have 2FA on.
   * Failures count towards the same limit as logins.
   */
  async confirm(session: Session, password: string | undefined, code: string | undefined, ip: string): Promise<ConfirmResult> {
    if (this.isLimited(ip)) return { ok: false, reason: "limited" };
    const hash = this.users.hashOf(session.userId);
    if (!password || !hash || !(await verifyPassword(password, hash))) {
      this.recordFailure(ip);
      return { ok: false, reason: "password" };
    }
    if (!this.users.byId(session.userId)?.twoFactor) return { ok: true };
    const factor = code?.trim() ? this.checkSecondFactor(session.userId, code) : null;
    if (!factor) {
      this.recordFailure(ip);
      return { ok: false, reason: "code" };
    }
    return { ok: true, factor };
  }

  /** An app code or an unused recovery code. Each works once. */
  private checkSecondFactor(userId: number, code: string): FactorUsed | null {
    const state = this.users.twoFactorOf(userId);
    if (!state) return null;
    const step = verifyCode(state.secret, code, this.now(), state.lastStep);
    if (step !== null) {
      this.users.markStepUsed(userId, step);
      return "app";
    }
    if (looksLikeRecoveryCode(code) && this.users.useRecoveryCode(userId, hashRecoveryCode(code))) return "recovery";
    return null;
  }

  // ---------- turning 2FA on and off ----------

  /** Start setting up 2FA: a new secret, kept in memory until a code proves the app has it. */
  startTwoFactor(session: Session): { secret: string; uri: string } {
    const secret = newSecret();
    this.setups.set(session.userId, { secret, expiresAt: this.now() + SETUP_MS });
    return { secret, uri: otpauthUri(secret, session.user) };
  }

  /** Finish setting up: the first code from the app. Returns the recovery codes (shown once), or null. */
  finishTwoFactor(session: Session, code: string, ip: string): string[] | null {
    const setup = this.setups.get(session.userId);
    if (!setup || setup.expiresAt <= this.now() || this.isLimited(ip)) return null;
    const step = verifyCode(setup.secret, code, this.now(), null);
    if (step === null) {
      this.recordFailure(ip);
      return null;
    }
    this.setups.delete(session.userId);
    const codes = newRecoveryCodes();
    this.users.setTwoFactor(session.userId, { secret: setup.secret, lastStep: step, recoveryHashes: codes.map(hashRecoveryCode) });
    return codes;
  }

  /** New recovery codes; the old ones stop working. */
  renewRecoveryCodes(userId: number): string[] | null {
    const state = this.users.twoFactorOf(userId);
    if (!state) return null;
    const codes = newRecoveryCodes();
    this.users.setTwoFactor(userId, { secret: state.secret, lastStep: state.lastStep ?? 0, recoveryHashes: codes.map(hashRecoveryCode) });
    return codes;
  }

  hasTwoFactor(userId: number): boolean {
    return this.users.twoFactorOf(userId) !== null;
  }

  /** Recovery codes left. */
  recoveryCodesLeft(userId: number): number {
    return this.users.twoFactorOf(userId)?.recoveryHashes.length ?? 0;
  }

  disableTwoFactor(userId: number) {
    this.setups.delete(userId);
    this.users.setTwoFactor(userId, null);
  }

  logout(token: string | undefined) {
    if (token) this.sessions.delete(token);
  }

  /** Tokens of this user's live sessions. */
  sessionsOf(userId: number): string[] {
    return [...this.sessions.values()].filter((s) => s.userId === userId && s.expiresAt > this.now()).map((s) => s.token);
  }

  /** End this user's sessions (all, or all but one). Returns the ended tokens. */
  endSessionsOf(userId: number, keep?: string): string[] {
    const ended = this.sessionsOf(userId).filter((t) => t !== keep);
    for (const t of ended) this.sessions.delete(t);
    return ended;
  }

  private recent(key: string): number[] {
    const cutoff = this.now() - WINDOW_MS;
    const list = (this.failures.get(key) ?? []).filter((t) => t > cutoff);
    this.failures.set(key, list);
    return list;
  }

  private isLimited(ip: string): boolean {
    return this.recent(ip).length >= MAX_FAILS_PER_IP || this.recent("*").length >= MAX_FAILS_GLOBAL;
  }

  private recordFailure(ip: string) {
    this.recent(ip).push(this.now());
    this.recent("*").push(this.now());
  }
}

/** Reads one cookie from a raw Cookie header (used for the WebSocket upgrade). */
export function readCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return undefined;
}
