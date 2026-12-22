/**
 * Passkeys this server trusts to approve changes and grant Auto, each tied to
 * one Outpost username. Only someone who can run a command on this server can
 * let a new one in (a one-time code from `pnpm passkey-code`), so the gateway
 * can't slip in a key of its own.
 */
import { randomInt } from "node:crypto";
import { normalPairCode } from "@outpost/shared";
import { nowIso, type Database } from "./database.js";

export type Passkey = {
  id: string;
  username: string;
  name: string;
  /** SPKI DER, base64. */
  publicKey: string;
  /** COSE algorithm: -7 ES256, -8 EdDSA, -257 RS256. */
  alg: number;
  signCount: number;
  createdAt: string;
  lastUsed: string | null;
};

type Row = { id: string; username: string; name: string; public_key: string; alg: number; sign_count: number; created_at: string; last_used: string | null };
const toPasskey = (r: Row): Passkey => ({
  id: r.id,
  username: r.username,
  name: r.name,
  publicKey: r.public_key,
  alg: r.alg,
  signCount: r.sign_count,
  createdAt: r.created_at,
  lastUsed: r.last_used,
});

/** No 0/O, 1/I/L: read off a terminal and typed into a browser. */
const ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
/** Codes are compared (and used as the HMAC key) without dashes, spaces or case. */
const normalCode = normalPairCode;

export class PasskeysRepo {
  constructor(private readonly database: Database) {}

  private get db() {
    return this.database.db;
  }

  list(username?: string): Passkey[] {
    const rows = username
      ? this.db.prepare("SELECT * FROM passkeys WHERE username = ? ORDER BY created_at").all(username)
      : this.db.prepare("SELECT * FROM passkeys ORDER BY username, created_at").all();
    return (rows as Row[]).map(toPasskey);
  }

  byId(id: string): Passkey | null {
    const r = this.db.prepare("SELECT * FROM passkeys WHERE id = ?").get(id) as Row | undefined;
    return r ? toPasskey(r) : null;
  }

  add(p: Omit<Passkey, "signCount" | "createdAt" | "lastUsed"> & { signCount?: number }): Passkey {
    this.db
      .prepare("INSERT INTO passkeys (id, username, name, public_key, alg, sign_count, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(p.id, p.username, p.name, p.publicKey, p.alg, p.signCount ?? 0, nowIso());
    return this.byId(p.id)!;
  }

  used(id: string, signCount: number) {
    this.db.prepare("UPDATE passkeys SET sign_count = ?, last_used = ? WHERE id = ?").run(signCount, nowIso(), id);
  }

  remove(id: string): boolean {
    return this.database.transaction(() => {
      this.db.prepare("DELETE FROM auto_grants WHERE passkey_id = ?").run(id);
      return Number(this.db.prepare("DELETE FROM passkeys WHERE id = ?").run(id).changes) > 0;
    });
  }

  /** A one-time code letting `username` add one passkey, for `minutes`. Shown once, by the command that makes it. */
  createCode(username: string, minutes: number): string {
    const raw = Array.from({ length: 12 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("");
    this.dropExpiredCodes();
    this.db.prepare("INSERT INTO pair_codes (code, username, expires_at) VALUES (?, ?, ?)").run(raw, username, new Date(Date.now() + minutes * 60_000).toISOString());
    return raw.match(/.{4}/g)!.join("-");
  }

  /** The codes waiting for this user (normalised). */
  codesFor(username: string): string[] {
    this.dropExpiredCodes();
    return (this.db.prepare("SELECT code FROM pair_codes WHERE username = ?").all(username) as { code: string }[]).map((r) => r.code);
  }

  useCode(code: string) {
    this.db.prepare("DELETE FROM pair_codes WHERE code = ?").run(normalCode(code));
  }

  dropCodes(username: string) {
    this.db.prepare("DELETE FROM pair_codes WHERE username = ?").run(username);
  }

  private dropExpiredCodes() {
    this.db.prepare("DELETE FROM pair_codes WHERE expires_at <= ?").run(nowIso());
  }

  grantAuto(username: string, workspaceId: number, until: Date, passkeyId: string) {
    this.db
      .prepare("INSERT INTO auto_grants (username, workspace_id, until, passkey_id) VALUES (?, ?, ?, ?) ON CONFLICT (username, workspace_id) DO UPDATE SET until = excluded.until, passkey_id = excluded.passkey_id")
      .run(username, workspaceId, until.toISOString(), passkeyId);
  }

  /** Until when this user may run Auto in this workspace (null: not granted, or over). */
  autoUntil(username: string, workspaceId: number): Date | null {
    const r = this.db.prepare("SELECT until FROM auto_grants WHERE username = ? AND workspace_id = ?").get(username, workspaceId) as { until: string } | undefined;
    if (!r || Date.parse(r.until) <= Date.now()) return null;
    return new Date(r.until);
  }
}
