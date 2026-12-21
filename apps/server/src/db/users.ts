/** User accounts and their roles. Password hashes and 2FA secrets never leave this file except to verify. */
import type { Role } from "@outpost/shared";
import { nowIso, type Database } from "./database.js";

export type User = {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  /** Signs in with an authenticator-app code as well. */
  twoFactor: boolean;
  createdAt: string;
  updatedAt: string;
};

export type TwoFactorState = { secret: string; lastStep: number | null; recoveryHashes: string[] };

type Row = {
  id: number;
  username: string;
  password_hash: string;
  role: Role;
  disabled: number;
  totp_secret: string | null;
  totp_last_step: number | null;
  recovery_codes: string;
  created_at: string;
  updated_at: string;
};

const toUser = (r: Row): User => ({
  id: r.id,
  username: r.username,
  role: r.role,
  disabled: r.disabled === 1,
  twoFactor: r.totp_secret !== null,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

export const USERNAME_RE = /^[A-Za-z0-9._-]{2,40}$/;

export class UsersRepo {
  constructor(private readonly d: Database) {}

  count(): number {
    return (this.d.db.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n;
  }

  list(): User[] {
    return (this.d.db.prepare("SELECT * FROM users ORDER BY username").all() as Row[]).map(toUser);
  }

  byId(id: number): User | null {
    const r = this.d.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as Row | undefined;
    return r ? toUser(r) : null;
  }

  /** For login only: the user and its hash. */
  credentials(username: string): { user: User; hash: string } | null {
    const r = this.d.db.prepare("SELECT * FROM users WHERE username = ?").get(username) as Row | undefined;
    return r ? { user: toUser(r), hash: r.password_hash } : null;
  }

  hashOf(id: number): string | null {
    const r = this.d.db.prepare("SELECT password_hash FROM users WHERE id = ?").get(id) as { password_hash: string } | undefined;
    return r?.password_hash ?? null;
  }

  create(username: string, passwordHash: string, role: Role): User {
    if (!USERNAME_RE.test(username)) throw new Error("Usernames are 2-40 letters, digits, dots, dashes or underscores.");
    const t = nowIso();
    const res = this.d.db
      .prepare("INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
      .run(username, passwordHash, role, t, t);
    return this.byId(Number(res.lastInsertRowid))!;
  }

  update(id: number, changes: { role?: Role; disabled?: boolean; passwordHash?: string }): User | null {
    const sets: string[] = [];
    const vals: (string | number)[] = [];
    if (changes.role) sets.push("role = ?"), vals.push(changes.role);
    if (changes.disabled !== undefined) sets.push("disabled = ?"), vals.push(changes.disabled ? 1 : 0);
    if (changes.passwordHash) sets.push("password_hash = ?"), vals.push(changes.passwordHash);
    if (sets.length) {
      sets.push("updated_at = ?");
      vals.push(nowIso());
      this.d.db.prepare(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).run(...vals, id);
    }
    return this.byId(id);
  }

  twoFactorOf(id: number): TwoFactorState | null {
    const r = this.d.db.prepare("SELECT totp_secret, totp_last_step, recovery_codes FROM users WHERE id = ?").get(id) as
      | Pick<Row, "totp_secret" | "totp_last_step" | "recovery_codes">
      | undefined;
    if (!r?.totp_secret) return null;
    return { secret: r.totp_secret, lastStep: r.totp_last_step, recoveryHashes: JSON.parse(r.recovery_codes) as string[] };
  }

  /** Turn 2FA on (or off with null). Turning it on stores the step of the code that proved it, so that code can't be used again. */
  setTwoFactor(id: number, value: { secret: string; lastStep: number; recoveryHashes: string[] } | null) {
    this.d.db
      .prepare("UPDATE users SET totp_secret = ?, totp_last_step = ?, recovery_codes = ?, updated_at = ? WHERE id = ?")
      .run(value?.secret ?? null, value?.lastStep ?? null, JSON.stringify(value?.recoveryHashes ?? []), nowIso(), id);
  }

  /** Remember the step of an accepted code. Only moves forward. */
  markStepUsed(id: number, step: number) {
    this.d.db.prepare("UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)").run(step, id, step);
  }

  /** Use up a recovery code. True if it was there. */
  useRecoveryCode(id: number, hash: string): boolean {
    const state = this.twoFactorOf(id);
    if (!state || !state.recoveryHashes.includes(hash)) return false;
    const rest = state.recoveryHashes.filter((h) => h !== hash);
    const res = this.d.db
      .prepare("UPDATE users SET recovery_codes = ? WHERE id = ? AND recovery_codes = ?")
      .run(JSON.stringify(rest), id, JSON.stringify(state.recoveryHashes));
    return res.changes === 1;
  }

  activeAdmins(): number {
    return (this.d.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get() as { n: number }).n;
  }
}
