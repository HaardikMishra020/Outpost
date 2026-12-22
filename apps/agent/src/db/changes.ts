/** Approved changes and the snapshots around them, so each can be undone. */
import type { ChangedFile, ChangeInfo } from "@outpost/shared";
import { nowIso, type Database } from "./database.js";

export type Change = ChangeInfo & {
  conversationId: string;
  workspaceId: number;
  before: string;
  after: string;
  undoneAt: string | null;
};

type Row = {
  area: string | null;
  id: string;
  conversation_id: string;
  workspace_id: number;
  tool: string;
  before_commit: string;
  after_commit: string;
  files: string;
  created_dirs: string;
  deleted_dirs: string;
  created_at: string;
  undone_at: string | null;
};

const toChange = (r: Row): Change => ({
  id: r.id,
  conversationId: r.conversation_id,
  workspaceId: r.workspace_id,
  tool: r.tool,
  before: r.before_commit,
  after: r.after_commit,
  files: JSON.parse(r.files) as ChangedFile[],
  createdDirs: JSON.parse(r.created_dirs) as string[],
  deletedDirs: JSON.parse(r.deleted_dirs) as string[],
  at: r.created_at,
  undoneAt: r.undone_at,
  ...(r.area ? { area: r.area } : {}),
});

export const changeInfo = (c: Change): ChangeInfo => ({
  id: c.id,
  tool: c.tool,
  files: c.files,
  createdDirs: c.createdDirs,
  deletedDirs: c.deletedDirs,
  at: c.at,
  ...(c.area ? { area: c.area } : {}),
});

export class ChangesRepo {
  constructor(private readonly d: Database) {}

  create(c: Omit<Change, "at" | "undoneAt">): Change {
    this.d.db
      .prepare(
        "INSERT INTO changes (id, conversation_id, workspace_id, tool, before_commit, after_commit, files, created_dirs, deleted_dirs, created_at, area) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run(
        c.id,
        c.conversationId,
        c.workspaceId,
        c.tool,
        c.before,
        c.after,
        JSON.stringify(c.files),
        JSON.stringify(c.createdDirs),
        JSON.stringify(c.deletedDirs),
        nowIso(),
        c.area ?? null,
      );
    return this.get(c.id)!;
  }

  get(id: string): Change | null {
    const r = this.d.db.prepare("SELECT * FROM changes WHERE id = ?").get(id) as Row | undefined;
    return r ? toChange(r) : null;
  }

  markUndone(id: string): string {
    const at = nowIso();
    this.d.db.prepare("UPDATE changes SET undone_at = ? WHERE id = ?").run(at, id);
    return at;
  }
}
