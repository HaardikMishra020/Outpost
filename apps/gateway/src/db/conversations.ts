/**
 * Saved conversations: metadata, the AI history (resent to the gateway on every
 * call, since the gateway keeps none) and the timeline the browser shows.
 */
import type { Message } from "@outpost/agent";
import type { ConversationSummary, PermissionMode, ServerMessage, TokenUsage } from "@outpost/shared";
import { nowIso, type Database } from "./database.js";

type Row = {
  id: string;
  user_id: number;
  workspace_id: number | null;
  title: string;
  model: string;
  history: string;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  created_at: string;
  updated_at: string;
  mode: PermissionMode;
  auto_until: string | null;
  auto_return: PermissionMode | null;
};

export type StoredConversation = Omit<ConversationSummary, "busy"> & {
  userId: number;
  /** The mode Auto switches back to when it ends. */
  autoReturn: PermissionMode | null;
};

const toStored = (r: Row): StoredConversation => ({
  id: r.id,
  userId: r.user_id,
  workspaceId: r.workspace_id ?? 0,
  title: r.title,
  model: r.model,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
  tokens: { input: r.input_tokens, output: r.output_tokens, cached: r.cached_tokens },
  mode: r.mode,
  autoUntil: r.auto_until,
  autoReturn: r.auto_return,
});

/** Only the newest entries of a long timeline are replayed. */
export const MAX_TIMELINE = 500;

export class ConversationsRepo {
  constructor(private readonly d: Database) {}

  create(
    id: string,
    userId: number,
    workspaceId: number,
    title: string,
    model: string,
    mode: { mode: PermissionMode; autoUntil: string | null; autoReturn: PermissionMode | null },
  ): StoredConversation {
    const t = nowIso();
    this.d.db
      .prepare(
        "INSERT INTO conversations (id, user_id, workspace_id, title, model, mode, auto_until, auto_return, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run(id, userId, workspaceId, title, model, mode.mode, mode.autoUntil, mode.autoReturn, t, t);
    return this.get(id)!;
  }

  get(id: string): StoredConversation | null {
    const r = this.d.db.prepare("SELECT * FROM conversations WHERE id = ?").get(id) as Row | undefined;
    return r ? toStored(r) : null;
  }

  /** Only returns the conversation if it belongs to this user. */
  getOwned(id: string, userId: number): StoredConversation | null {
    const c = this.get(id);
    return c && c.userId === userId ? c : null;
  }

  listForUser(userId: number): StoredConversation[] {
    return (
      this.d.db.prepare("SELECT * FROM conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT 500").all(userId) as Row[]
    ).map(toStored);
  }

  history(id: string): Message[] {
    const r = this.d.db.prepare("SELECT history FROM conversations WHERE id = ?").get(id) as { history: string } | undefined;
    return r ? (JSON.parse(r.history) as Message[]) : [];
  }

  saveHistory(id: string, history: Message[]) {
    this.d.db.prepare("UPDATE conversations SET history = ?, updated_at = ? WHERE id = ?").run(JSON.stringify(history), nowIso(), id);
  }

  addUsage(id: string, u: TokenUsage) {
    this.d.db
      .prepare(
        "UPDATE conversations SET input_tokens = input_tokens + ?, output_tokens = output_tokens + ?, cached_tokens = cached_tokens + ?, updated_at = ? WHERE id = ?",
      )
      .run(u.input, u.output, u.cached, nowIso(), id);
  }

  rename(id: string, title: string) {
    this.d.db.prepare("UPDATE conversations SET title = ?, updated_at = ? WHERE id = ?").run(title, nowIso(), id);
  }

  setModel(id: string, model: string) {
    this.d.db.prepare("UPDATE conversations SET model = ?, updated_at = ? WHERE id = ?").run(model, nowIso(), id);
  }

  setMode(id: string, m: { mode: PermissionMode; autoUntil: string | null; autoReturn: PermissionMode | null }) {
    this.d.db.prepare("UPDATE conversations SET mode = ?, auto_until = ?, auto_return = ? WHERE id = ?").run(m.mode, m.autoUntil, m.autoReturn, id);
  }

  /** Conversations in Auto whose time is up. */
  autoEnded(nowIsoStr: string): { id: string; userId: number }[] {
    return (
      this.d.db.prepare("SELECT id, user_id FROM conversations WHERE mode = 'auto' AND (auto_until IS NULL OR auto_until <= ?)").all(nowIsoStr) as {
        id: string;
        user_id: number;
      }[]
    ).map((r) => ({ id: r.id, userId: r.user_id }));
  }

  /** Conversations of a workspace, for lowering their modes when the workspace's limit drops. */
  inWorkspace(workspaceId: number): StoredConversation[] {
    return (this.d.db.prepare("SELECT * FROM conversations WHERE workspace_id = ?").all(workspaceId) as Row[]).map(toStored);
  }

  touch(id: string) {
    this.d.db.prepare("UPDATE conversations SET updated_at = ? WHERE id = ?").run(nowIso(), id);
  }

  delete(id: string) {
    this.d.db.prepare("DELETE FROM conversations WHERE id = ?").run(id);
  }

  appendTimeline(id: string, seq: number, msg: ServerMessage) {
    this.d.db.prepare("INSERT INTO timeline (conversation_id, seq, message) VALUES (?, ?, ?)").run(id, seq, JSON.stringify(msg));
  }

  /** The newest MAX_TIMELINE entries, oldest first, and the next free seq. */
  timeline(id: string): { messages: ServerMessage[]; nextSeq: number } {
    const rows = this.d.db
      .prepare("SELECT seq, message FROM timeline WHERE conversation_id = ? ORDER BY seq DESC LIMIT ?")
      .all(id, MAX_TIMELINE) as { seq: number; message: string }[];
    rows.reverse();
    return { messages: rows.map((r) => JSON.parse(r.message) as ServerMessage), nextSeq: (rows.at(-1)?.seq ?? 0) + 1 };
  }

  /** Every timeline entry, for export. */
  fullTimeline(id: string): ServerMessage[] {
    return (
      this.d.db.prepare("SELECT message FROM timeline WHERE conversation_id = ? ORDER BY seq").all(id) as { message: string }[]
    ).map((r) => JSON.parse(r.message) as ServerMessage);
  }

  /** Conversations not touched since `cutoff`, for the retention clean-up. */
  olderThan(cutoffIso: string): { id: string; userId: number }[] {
    return (
      this.d.db.prepare("SELECT id, user_id FROM conversations WHERE updated_at < ?").all(cutoffIso) as { id: string; user_id: number }[]
    ).map((r) => ({ id: r.id, userId: r.user_id }));
  }
}
