/**
 * Login and sessions for one (or a few) users.
 * Sessions live in memory: a restart logs everyone out, which is fine for the MVP.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";
import { verifyPassword } from "./password.js";

export const SESSION_COOKIE = "outpost_session";

export type Session = { token: string; user: string; expiresAt: number };

const WINDOW_MS = 15 * 60_000;
const MAX_FAILS_PER_IP = 5;
const MAX_FAILS_GLOBAL = 20;

export class AuthService {
  private readonly sessions = new Map<string, Session>();
  private readonly failures = new Map<string, number[]>();

  constructor(
    private readonly opts: { username: string; passwordHash: string; sessionHours: number },
    private readonly now: () => number = Date.now,
  ) {}

  /** Returns a session, or a reason. Same answer for wrong user and wrong password. */
  async login(username: string, password: string, ip: string): Promise<{ session: Session } | { error: string; status: number }> {
    if (this.isLimited(ip)) return { error: "Too many attempts. Try again later.", status: 429 };

    const userOk = safeEqual(username, this.opts.username);
    // Always run the hash, so timing does not reveal whether the user exists.
    const passOk = await verifyPassword(password, this.opts.passwordHash);
    if (!userOk || !passOk) {
      this.recordFailure(ip);
      return { error: "Wrong username or password.", status: 401 };
    }
    this.failures.delete(ip);
    const session: Session = {
      token: randomBytes(32).toString("base64url"),
      user: this.opts.username,
      expiresAt: this.now() + this.opts.sessionHours * 3_600_000,
    };
    this.sessions.set(session.token, session);
    return { session };
  }

  validate(token: string | undefined): Session | null {
    if (!token) return null;
    const s = this.sessions.get(token);
    if (!s) return null;
    if (s.expiresAt <= this.now()) {
      this.sessions.delete(token);
      return null;
    }
    return s;
  }

  logout(token: string | undefined) {
    if (token) this.sessions.delete(token);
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

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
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
