/**
 * Login, sessions and roles.
 * Users and roles live in the database; sessions live in memory (a restart
 * logs everyone out). Every validate() reads the user again, so disabling a
 * user or changing a role takes effect on the next request.
 */
import { randomBytes } from "node:crypto";
import type { Role } from "@outpost/shared";
import type { UsersRepo } from "../db/users.js";
import { hashPassword, verifyPassword } from "./password.js";

export const SESSION_COOKIE = "outpost_session";

export type Session = { token: string; userId: number; user: string; role: Role; expiresAt: number };

const WINDOW_MS = 15 * 60_000;
const MAX_FAILS_PER_IP = 5;
const MAX_FAILS_GLOBAL = 20;

export class AuthService {
  private readonly sessions = new Map<string, Session>();
  private readonly failures = new Map<string, number[]>();
  /** Compared against when the user does not exist, so timing does not reveal it. */
  private dummyHash?: Promise<string>;

  constructor(
    private readonly users: UsersRepo,
    private readonly opts: { sessionHours: number },
    private readonly now: () => number = Date.now,
  ) {}

  /** Returns a session, or a reason. Same answer for a wrong user, a wrong password and a disabled user. */
  async login(username: string, password: string, ip: string): Promise<{ session: Session } | { error: string; status: number }> {
    if (this.isLimited(ip)) return { error: "Too many attempts. Try again later.", status: 429 };

    const found = this.users.credentials(username);
    this.dummyHash ??= hashPassword(randomBytes(24).toString("base64"));
    // Always run the hash, so timing does not reveal whether the user exists.
    const passOk = await verifyPassword(password, found?.hash ?? (await this.dummyHash));
    if (!found || !passOk || found.user.disabled) {
      this.recordFailure(ip);
      return { error: "Wrong username or password.", status: 401 };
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
    return { session };
  }

  validate(token: string | undefined): Session | null {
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
   * Re-check the signed-in user's password before an admin change.
   * Failures count towards the same limit as logins.
   */
  async confirmPassword(session: Session, password: string | undefined, ip: string): Promise<boolean> {
    if (this.isLimited(ip)) return false;
    const hash = this.users.hashOf(session.userId);
    const ok = !!password && !!hash && (await verifyPassword(password, hash));
    if (!ok) this.recordFailure(ip);
    return ok;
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
