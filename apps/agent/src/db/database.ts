/**
 * The agent's own data: the changes it made and the snapshots around them,
 * kept with the snapshots so undo works without the gateway holding any of it.
 * SQLite through Node's built-in node:sqlite (no native dependency).
 *
 * The file lives outside every folder the agent may touch (checked in config).
 * secure_delete makes SQLite overwrite deleted rows, so a deleted conversation
 * does not linger in free pages of the file.
 */
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const MIGRATIONS = [
  // 1: approved changes, with the snapshots before and after, for undo (they live with the snapshots)
  `
  CREATE TABLE changes (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    workspace_id    INTEGER NOT NULL,
    tool            TEXT NOT NULL,
    before_commit   TEXT NOT NULL,
    after_commit    TEXT NOT NULL,
    files           TEXT NOT NULL,
    created_dirs    TEXT NOT NULL,
    deleted_dirs    TEXT NOT NULL DEFAULT '[]',
    created_at      TEXT NOT NULL,
    undone_at       TEXT
  );
  CREATE INDEX changes_by_conversation ON changes (conversation_id);
  `,
];

export class Database {
  readonly db: DatabaseSync;

  /** `file` is a path, or ":memory:" for tests. */
  constructor(file: string) {
    if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000;");
    if (file !== ":memory:") this.db.exec("PRAGMA journal_mode = WAL;");
    this.migrate();
  }

  private migrate() {
    const { user_version: current } = this.db.prepare("PRAGMA user_version").get() as { user_version: number };
    for (let v = current; v < MIGRATIONS.length; v++) {
      this.transaction(() => {
        this.db.exec(MIGRATIONS[v]!);
        this.db.exec(`PRAGMA user_version = ${v + 1}`);
      });
    }
  }

  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  close() {
    if (this.db.isOpen) this.db.close();
  }
}

export const nowIso = () => new Date().toISOString();
