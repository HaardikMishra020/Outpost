/** The admins' allow / ask / deny rules (step 8). */
import type { Rule, RuleInput } from "@outpost/agent";
import { nowIso, type Database } from "./database.js";

export type StoredRule = Rule & { createdBy: string; createdAt: string; signed: boolean };

type Row = { id: string; effect: string; kind: string; pattern: string; created_by: string; passkey_id: string | null; created_at: string };

const toRule = (r: Row): StoredRule => ({
  id: r.id,
  effect: r.effect as Rule["effect"],
  kind: r.kind as Rule["kind"],
  pattern: r.pattern,
  createdBy: r.created_by,
  createdAt: r.created_at,
  signed: !!r.passkey_id,
});

export class RulesRepo {
  constructor(private readonly d: Database) {}

  list(): StoredRule[] {
    return (this.d.db.prepare("SELECT * FROM rules ORDER BY created_at, id").all() as Row[]).map(toRule);
  }

  get(id: string): StoredRule | null {
    const r = this.d.db.prepare("SELECT * FROM rules WHERE id = ?").get(id) as Row | undefined;
    return r ? toRule(r) : null;
  }

  find(r: RuleInput): StoredRule | null {
    const row = this.d.db.prepare("SELECT * FROM rules WHERE effect = ? AND kind = ? AND pattern = ?").get(r.effect, r.kind, r.pattern) as Row | undefined;
    return row ? toRule(row) : null;
  }

  add(id: string, r: RuleInput, by: string, passkeyId: string | null): StoredRule {
    this.d.db
      .prepare("INSERT INTO rules (id, effect, kind, pattern, created_by, passkey_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(id, r.effect, r.kind, r.pattern, by, passkeyId, nowIso());
    return this.get(id)!;
  }

  remove(id: string) {
    this.d.db.prepare("DELETE FROM rules WHERE id = ?").run(id);
  }
}
