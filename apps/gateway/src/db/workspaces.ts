/**
 * Workspaces: the folders conversations work in. Created by an admin, always
 * inside one of the workspace roots from the server config (checked by the
 * service before anything is stored here).
 */
import { nowIso, type Database } from "./database.js";

import type { MaxMode } from "@outpost/shared";

export type WorkspaceMode = "read" | "write";

export type Workspace = {
  id: number;
  name: string;
  path: string;
  mode: WorkspaceMode;
  /** File types the agent may write here; null means the server's list. */
  writeExtensions: string[] | null;
  /** Ids of the extra MCP servers (from mcp.json) turned on here. */
  mcpServers: string[];
  /** The most automatic permission mode its conversations may use. */
  maxMode: MaxMode;
  /** Whether the AI may run commands here (in the agent's sandbox). */
  commands: boolean;
  /** Sites those commands may reach over HTTPS; empty: no network. */
  commandHosts: string[];
  /** Steps, tokens and minutes per task; null: the defaults. */
  taskLimits: TaskLimits | null;
  archived: boolean;
  createdAt: string;
};

export type TaskLimits = { steps: number; tokens: number; minutes: number };

type Row = {
  id: number;
  name: string;
  path: string;
  mode: WorkspaceMode;
  write_extensions: string | null;
  mcp_servers: string;
  max_mode: MaxMode;
  commands: number;
  command_hosts: string;
  task_limits: string | null;
  archived: number;
  created_at: string;
};

const toWorkspace = (r: Row): Workspace => ({
  id: r.id,
  name: r.name,
  path: r.path,
  mode: r.mode,
  writeExtensions: r.write_extensions ? (JSON.parse(r.write_extensions) as string[]) : null,
  mcpServers: JSON.parse(r.mcp_servers || "[]") as string[],
  maxMode: r.max_mode,
  commands: r.commands === 1,
  commandHosts: JSON.parse(r.command_hosts || "[]") as string[],
  taskLimits: r.task_limits ? (JSON.parse(r.task_limits) as TaskLimits) : null,
  archived: r.archived === 1,
  createdAt: r.created_at,
});

export type WorkspaceChanges = {
  name?: string;
  mode?: WorkspaceMode;
  writeExtensions?: string[] | null;
  mcpServers?: string[];
  maxMode?: MaxMode;
  commands?: boolean;
  commandHosts?: string[];
  taskLimits?: TaskLimits | null;
  archived?: boolean;
};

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

  create(w: {
    name: string;
    path: string;
    mode: WorkspaceMode;
    writeExtensions: string[] | null;
    mcpServers?: string[];
    maxMode?: MaxMode;
    commands?: boolean;
    commandHosts?: string[];
    taskLimits?: TaskLimits | null;
  }): Workspace {
    const t = nowIso();
    const res = this.d.db
      .prepare(
        "INSERT INTO workspaces (name, path, mode, write_extensions, mcp_servers, max_mode, commands, command_hosts, task_limits, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run(
        w.name,
        w.path,
        w.mode,
        w.writeExtensions ? JSON.stringify(w.writeExtensions) : null,
        JSON.stringify(w.mcpServers ?? []),
        w.maxMode ?? "risky",
        w.commands ? 1 : 0,
        JSON.stringify(w.commandHosts ?? []),
        w.taskLimits ? JSON.stringify(w.taskLimits) : null,
        t,
        t,
      );
    return this.byId(Number(res.lastInsertRowid))!;
  }

  update(
    id: number,
    c: WorkspaceChanges,
  ): Workspace | null {
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    if (c.name !== undefined) sets.push("name = ?"), vals.push(c.name);
    if (c.mode !== undefined) sets.push("mode = ?"), vals.push(c.mode);
    if (c.writeExtensions !== undefined) sets.push("write_extensions = ?"), vals.push(c.writeExtensions ? JSON.stringify(c.writeExtensions) : null);
    if (c.mcpServers !== undefined) sets.push("mcp_servers = ?"), vals.push(JSON.stringify(c.mcpServers));
    if (c.maxMode !== undefined) sets.push("max_mode = ?"), vals.push(c.maxMode);
    if (c.commands !== undefined) sets.push("commands = ?"), vals.push(c.commands ? 1 : 0);
    if (c.commandHosts !== undefined) sets.push("command_hosts = ?"), vals.push(JSON.stringify(c.commandHosts));
    if (c.taskLimits !== undefined) sets.push("task_limits = ?"), vals.push(c.taskLimits ? JSON.stringify(c.taskLimits) : null);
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
