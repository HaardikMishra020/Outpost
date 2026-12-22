/**
 * Outpost's own data: users, saved conversations, admin settings.
 * SQLite through Node's built-in node:sqlite (no native dependency).
 *
 * The file lives outside every folder the agent may touch (checked in config).
 * secure_delete makes SQLite overwrite deleted rows, so a deleted conversation
 * does not linger in free pages of the file.
 */
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const MIGRATIONS: string[] = [
  // 1: users, conversations, timeline, settings
  `
  CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
  );
  CREATE TABLE conversations (
    id            TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title         TEXT NOT NULL,
    model         TEXT NOT NULL,
    history       TEXT NOT NULL DEFAULT '[]',
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
  );
  CREATE INDEX conversations_by_user ON conversations (user_id, updated_at DESC);
  CREATE TABLE timeline (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    message         TEXT NOT NULL,
    PRIMARY KEY (conversation_id, seq)
  );
  CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  `,
  // 2: workspaces; every conversation belongs to one
  `
  CREATE TABLE workspaces (
    id               INTEGER PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    path             TEXT NOT NULL UNIQUE,
    mode             TEXT NOT NULL CHECK (mode IN ('read', 'write')),
    write_extensions TEXT,
    archived         INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
  );
  ALTER TABLE conversations ADD COLUMN workspace_id INTEGER REFERENCES workspaces(id);
  `,
  // 3: approved changes, with the snapshots before and after, for undo
  `
  CREATE TABLE changes (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    workspace_id    INTEGER NOT NULL REFERENCES workspaces(id),
    tool            TEXT NOT NULL,
    before_commit   TEXT NOT NULL,
    after_commit    TEXT NOT NULL,
    files           TEXT NOT NULL,
    created_dirs    TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    undone_at       TEXT
  );
  CREATE INDEX changes_by_conversation ON changes (conversation_id);
  `,
  // 4: folders a change deleted (for the delete tool's undo)
  `
  ALTER TABLE changes ADD COLUMN deleted_dirs TEXT NOT NULL DEFAULT '[]';
  `,
  // 5: extra MCP servers (from mcp.json) turned on per workspace
  `
  ALTER TABLE workspaces ADD COLUMN mcp_servers TEXT NOT NULL DEFAULT '[]';
  `,
  // 6: optional two-factor sign-in (authenticator app), with one-time recovery codes (hashes only)
  `
  ALTER TABLE users ADD COLUMN totp_secret TEXT;
  ALTER TABLE users ADD COLUMN totp_last_step INTEGER;
  ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]';
  `,
  // 7: permission modes: the most automatic mode per workspace, the mode per conversation (Auto with an end time)
  `
  ALTER TABLE workspaces ADD COLUMN max_mode TEXT NOT NULL DEFAULT 'risky' CHECK (max_mode IN ('ask', 'risky', 'auto'));
  ALTER TABLE conversations ADD COLUMN mode TEXT NOT NULL DEFAULT 'risky' CHECK (mode IN ('plan', 'ask', 'risky', 'auto'));
  ALTER TABLE conversations ADD COLUMN auto_until TEXT;
  ALTER TABLE conversations ADD COLUMN auto_return TEXT;
  `,
  // 8: enrolled servers (agents) and their one-time enrolment codes (hashes only)
  `
  CREATE TABLE agents (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    cert_serial   TEXT,
    prev_serial   TEXT,
    cert_expires  TEXT,
    created_at    TEXT NOT NULL,
    enrolled_at   TEXT,
    last_seen     TEXT,
    revoked_at    TEXT
  );
  CREATE TABLE enrol_codes (
    code_hash  TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    used_at    TEXT
  );
  `,
  // 9: commands per workspace (off until an admin turns them on) and the sites they may reach
  `
  ALTER TABLE workspaces ADD COLUMN commands INTEGER NOT NULL DEFAULT 0;
  ALTER TABLE workspaces ADD COLUMN command_hosts TEXT NOT NULL DEFAULT '[]';
  `,
  // 10: task limits per workspace (steps, tokens, minutes; null: the defaults)
  `
  ALTER TABLE workspaces ADD COLUMN task_limits TEXT;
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
