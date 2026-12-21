/** User accounts and their roles. Password hashes never leave this file except to verify. */
import type { Role } from "@outpost/shared";
import { nowIso, type Database } from "./database.js";

export type User = {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  createdAt: string;
  updatedAt: string;
};

type Row = {
  id: number;
  username: string;
  password_hash: string;
  role: Role;
  disabled: number;
  created_at: string;
  updated_at: string;
};

const toUser = (r: Row): User => ({
  id: r.id,
  username: r.username,
  role: r.role,
  disabled: r.disabled === 1,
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

  activeAdmins(): number {
    return (this.d.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get() as { n: number }).n;
  }
}
