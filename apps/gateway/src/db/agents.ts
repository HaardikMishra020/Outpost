/**
 * Servers whose agent may connect: each gets a one-time enrolment code, then a
 * client certificate from the private CA. Only the current certificate (and,
 * right after a renewal, the one before it) is accepted; revoking ends both.
 * One server for now: enrolling a new one revokes the others.
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { nowIso, type Database } from "./database.js";

export type AgentStatus = "pending" | "active" | "revoked";

export type AgentRecord = {
  id: string;
  name: string;
  status: AgentStatus;
  certSerial: string | null;
  certExpires: string | null;
  createdAt: string;
  enrolledAt: string | null;
  lastSeen: string | null;
  revokedAt: string | null;
  /** For a pending one: when its code stops working. */
  codeExpires: string | null;
};

type Row = {
  id: string;
  name: string;
  status: AgentStatus;
  cert_serial: string | null;
  prev_serial: string | null;
  cert_expires: string | null;
  created_at: string;
  enrolled_at: string | null;
  last_seen: string | null;
  revoked_at: string | null;
  code_expires: string | null;
};

const toAgent = (r: Row): AgentRecord => ({
  id: r.id,
  name: r.name,
  status: r.status,
  certSerial: r.cert_serial,
  certExpires: r.cert_expires,
  createdAt: r.created_at,
  enrolledAt: r.enrolled_at,
  lastSeen: r.last_seen,
  revokedAt: r.revoked_at,
  codeExpires: r.code_expires,
});

export const hashCode = (code: string) => createHash("sha256").update(code).digest("hex");

const SELECT = `SELECT a.*, (SELECT MAX(expires_at) FROM enrol_codes c WHERE c.agent_id = a.id AND c.used_at IS NULL) AS code_expires FROM agents a`;

export class AgentsRepo {
  constructor(private readonly d: Database) {}

  list(): AgentRecord[] {
    return (this.d.db.prepare(`${SELECT} ORDER BY a.created_at`).all() as Row[]).map(toAgent);
  }

  byId(id: string): AgentRecord | null {
    const r = this.d.db.prepare(`${SELECT} WHERE a.id = ?`).get(id) as Row | undefined;
    return r ? toAgent(r) : null;
  }

  /** The active agent whose current (or, just after renewing, previous) certificate this is. */
  bySerial(serial: string): AgentRecord | null {
    const r = this.d.db.prepare(`${SELECT} WHERE a.status = 'active' AND (a.cert_serial = ? OR a.prev_serial = ?)`).get(serial, serial) as Row | undefined;
    return r ? toAgent(r) : null;
  }

  activeCount(): number {
    return (this.d.db.prepare("SELECT COUNT(*) AS n FROM agents WHERE status = 'active'").get() as { n: number }).n;
  }

  /** A server waiting for its agent, and the one-time code (shown once; only its hash is kept). */
  createPending(name: string, minutes: number): { agent: AgentRecord; code: string } {
    const id = randomUUID();
    const code = randomBytes(24).toString("base64url");
    const now = nowIso();
    this.d.transaction(() => {
      this.d.db.prepare("INSERT INTO agents (id, name, status, created_at) VALUES (?, ?, 'pending', ?)").run(id, name, now);
      this.d.db
        .prepare("INSERT INTO enrol_codes (code_hash, agent_id, expires_at) VALUES (?, ?, ?)")
        .run(hashCode(code), id, new Date(Date.now() + minutes * 60_000).toISOString());
    });
    return { agent: this.byId(id)!, code };
  }

  /** Use a code once: returns its pending agent, or null if unknown, used or expired. */
  takeCode(code: string): AgentRecord | null {
    return this.d.transaction(() => {
      const row = this.d.db.prepare("SELECT agent_id, expires_at, used_at FROM enrol_codes WHERE code_hash = ?").get(hashCode(code)) as
        | { agent_id: string; expires_at: string; used_at: string | null }
        | undefined;
      if (!row || row.used_at || Date.parse(row.expires_at) <= Date.now()) return null;
      this.d.db.prepare("UPDATE enrol_codes SET used_at = ? WHERE code_hash = ?").run(nowIso(), hashCode(code));
      const agent = this.byId(row.agent_id);
      return agent?.status === "pending" ? agent : null;
    });
  }

  /** Enrolled: its certificate is now the one accepted. Other servers are revoked (one server for now). */
  activate(id: string, serial: string, expires: Date): string[] {
    return this.d.transaction(() => {
      const now = nowIso();
      const others = (this.d.db.prepare("SELECT id FROM agents WHERE status = 'active' AND id <> ?").all(id) as { id: string }[]).map((r) => r.id);
      for (const o of others) this.revoke(o);
      this.d.db
        .prepare("UPDATE agents SET status = 'active', cert_serial = ?, prev_serial = NULL, cert_expires = ?, enrolled_at = ? WHERE id = ?")
        .run(serial, expires.toISOString(), now, id);
      return others;
    });
  }

  /** A renewed certificate; the old one still works until the new one is first used. */
  renewed(id: string, serial: string, expires: Date) {
    this.d.db
      .prepare("UPDATE agents SET prev_serial = cert_serial, cert_serial = ?, cert_expires = ? WHERE id = ? AND status = 'active'")
      .run(serial, expires.toISOString(), id);
  }

  /** Connected with this certificate: if it is the current one, the old one stops working. */
  seen(id: string, serial: string) {
    this.d.db
      .prepare("UPDATE agents SET last_seen = ?, prev_serial = CASE WHEN cert_serial = ? THEN NULL ELSE prev_serial END WHERE id = ?")
      .run(nowIso(), serial, id);
  }

  revoke(id: string): boolean {
    const res = this.d.db
      .prepare("UPDATE agents SET status = 'revoked', revoked_at = ?, cert_serial = NULL, prev_serial = NULL WHERE id = ? AND status <> 'revoked'")
      .run(nowIso(), id);
    this.d.db.prepare("UPDATE enrol_codes SET used_at = COALESCE(used_at, ?) WHERE agent_id = ?").run(nowIso(), id);
    return res.changes === 1;
  }

  /** Pending servers whose code ran out are of no use: forget them. */
  dropExpiredPending() {
    this.d.db
      .prepare(
        "DELETE FROM agents WHERE status = 'pending' AND NOT EXISTS (SELECT 1 FROM enrol_codes c WHERE c.agent_id = agents.id AND c.used_at IS NULL AND c.expires_at > ?)",
      )
      .run(nowIso());
  }
}
