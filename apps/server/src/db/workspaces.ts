/**
 * Workspaces: the folders conversations work in. Created by an admin, always
 * inside one of the workspace roots from the server config (checked by the
 * service before anything is stored here).
 */
import { nowIso, type Database } from "./database.js";

export type WorkspaceMode = "read" | "write";

export type Workspace = {
  id: number;
  name: string;
  path: string;
  mode: WorkspaceMode;
  /** File types the agent may write here; null means the server's list. */
  writeExtensions: string[] | null;
  archived: boolean;
  createdAt: string;
};

type Row = {
  id: number;
  name: string;
  path: string;
  mode: WorkspaceMode;
  write_extensions: string | null;
  archived: number;
  created_at: string;
};

const toWorkspace = (r: Row): Workspace => ({
  id: r.id,
  name: r.name,
  path: r.path,
  mode: r.mode,
  writeExtensions: r.write_extensions ? (JSON.parse(r.write_extensions) as string[]) : null,
  archived: r.archived === 1,
  createdAt: r.created_at,
});

export const WORKSPACE_NAME_RE = /^[\p{L}\p{N} ._-]{1,40}$/u;

export class WorkspacesRepo {
  constructor(private readonly d: Database) {}

  list(): Workspace[] {
    return (this.d.db.prepare("SELECT * FROM workspaces ORDER BY archived, name").all() as Row[]).map(toWorkspace);
  }

  byId(id: number): Workspace | null {
    const r = this.d.db.prepare("SELECT * FROM workspaces WHERE id = ?").get(id) as Row | undefined;
    return r ? toWorkspace(r) : null;
  }

  byName(name: string): Workspace | null {
    const r = this.d.db.prepare("SELECT * FROM workspaces WHERE name = ?").get(name) as Row | undefined;
    return r ? toWorkspace(r) : null;
  }

  byPath(p: string): Workspace | null {
    const r = this.d.db.prepare("SELECT * FROM workspaces WHERE path = ?").get(p) as Row | undefined;
    return r ? toWorkspace(r) : null;
  }

  count(): number {
    return (this.d.db.prepare("SELECT COUNT(*) AS n FROM workspaces").get() as { n: number }).n;
  }

  create(w: { name: string; path: string; mode: WorkspaceMode; writeExtensions: string[] | null }): Workspace {
    const t = nowIso();
    const res = this.d.db
      .prepare("INSERT INTO workspaces (name, path, mode, write_extensions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(w.name, w.path, w.mode, w.writeExtensions ? JSON.stringify(w.writeExtensions) : null, t, t);
    return this.byId(Number(res.lastInsertRowid))!;
  }

  update(id: number, c: { name?: string; mode?: WorkspaceMode; writeExtensions?: string[] | null; archived?: boolean }): Workspace | null {
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    if (c.name !== undefined) sets.push("name = ?"), vals.push(c.name);
    if (c.mode !== undefined) sets.push("mode = ?"), vals.push(c.mode);
    if (c.writeExtensions !== undefined) sets.push("write_extensions = ?"), vals.push(c.writeExtensions ? JSON.stringify(c.writeExtensions) : null);
    if (c.archived !== undefined) sets.push("archived = ?"), vals.push(c.archived ? 1 : 0);
    if (sets.length) {
      sets.push("updated_at = ?");
      vals.push(nowIso());
      this.d.db.prepare(`UPDATE workspaces SET ${sets.join(", ")} WHERE id = ?`).run(...vals, id);
    }
    return this.byId(id);
  }

  /** Conversations from before workspaces existed belong to the first one. */
  adoptOrphanConversations(id: number) {
    this.d.db.prepare("UPDATE conversations SET workspace_id = ? WHERE workspace_id IS NULL").run(id);
  }
}
