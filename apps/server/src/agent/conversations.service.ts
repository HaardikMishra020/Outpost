/**
 * Saved conversations: loading, creating, renaming, deleting, exporting, and
 * deleting old ones (retention). A conversation is loaded while a tab shows it
 * or an instruction runs in it, and unloaded afterwards.
 *
 * Every lookup checks the owner: a user can only ever see their own conversations.
 */
import { randomUUID } from "node:crypto";
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnModuleDestroy } from "@nestjs/common";
import type { ConversationSummary, ServerMessage, TokenUsage } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { Store } from "../db/store.js";
import { Conversation } from "./conversation.js";

export const DEFAULT_TITLE = "New conversation";
const MAX_RUNNING_PER_USER = 3;
const CLEANUP_EVERY_MS = 60 * 60_000;

@Injectable()
export class ConversationsService implements OnApplicationBootstrap, OnModuleDestroy {
  private readonly logger = new Logger("Conversations");
  private readonly live = new Map<string, Conversation>();
  private readonly listListeners = new Set<(userId: number) => void>();
  private cleanupTimer?: NodeJS.Timeout;

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly store: Store,
    private readonly audit: AuditService,
  ) {}

  onApplicationBootstrap() {
    this.cleanup();
    this.cleanupTimer = setInterval(() => this.cleanup(), CLEANUP_EVERY_MS);
    this.cleanupTimer.unref();
  }

  onModuleDestroy() {
    clearInterval(this.cleanupTimer);
    for (const c of this.live.values()) c.shutdown("Outpost was shut down while this instruction was running, so it was stopped.");
  }

  /** Called with a user id whenever that user's list changed. */
  onListChanged(fn: (userId: number) => void) {
    this.listListeners.add(fn);
  }
  notifyList(userId: number) {
    for (const fn of this.listListeners) fn(userId);
  }

  list(userId: number): ConversationSummary[] {
    return this.store.conversations.listForUser(userId).map((c) => {
      const live = this.live.get(c.id);
      const { userId: _u, ...rest } = live?.meta ?? c;
      return { ...rest, busy: live?.busy ?? false };
    });
  }

  /** The conversation if it exists and belongs to this user; loads it if needed. */
  open(id: string, userId: number): Conversation | null {
    const live = this.live.get(id);
    if (live) return live.userId === userId ? live : null;
    const meta = this.store.conversations.getOwned(id, userId);
    if (!meta) return null;
    const { messages, nextSeq } = this.store.conversations.timeline(id);
    const conv = new Conversation({
      meta,
      approvalMs: this.cfg.approvalSeconds * 1000,
      history: this.store.conversations.history(id),
      timeline: messages,
      nextSeq,
      persist: (seq, msg) => this.persist(conv, seq, msg),
    });
    // Nothing can be running or waiting in a conversation that was not loaded.
    conv.closeLeftovers("Outpost restarted while this instruction was running, so it was stopped.");
    this.live.set(id, conv);
    return conv;
  }

  create(userId: number, workspaceId: number, model: string): Conversation {
    const meta = this.store.conversations.create(randomUUID(), userId, workspaceId, DEFAULT_TITLE, model);
    const conv = new Conversation({
      meta,
      approvalMs: this.cfg.approvalSeconds * 1000,
      persist: (seq, msg) => this.persist(conv, seq, msg),
    });
    this.live.set(meta.id, conv);
    this.notifyList(userId);
    return conv;
  }

  /** Unload once no tab shows it and nothing runs in it. */
  release(conv: Conversation) {
    if (!conv.busy && conv.listeners === 0 && this.live.get(conv.id) === conv) this.live.delete(conv.id);
  }

  runningFor(userId: number): number {
    return [...this.live.values()].filter((c) => c.userId === userId && c.busy).length;
  }
  canStart(userId: number) {
    return this.runningFor(userId) < MAX_RUNNING_PER_USER;
  }

  /** Name the conversation after its first instruction. */
  titleFromFirstInstruction(conv: Conversation, instruction: string) {
    if (conv.meta.title !== DEFAULT_TITLE) return;
    const firstLine = instruction.split("\n")[0]!.trim();
    this.rename(conv.id, conv.userId, firstLine.length > 60 ? `${firstLine.slice(0, 57)}…` : firstLine);
  }

  rename(id: string, userId: number, title: string): boolean {
    if (!this.store.conversations.getOwned(id, userId)) return false;
    this.store.conversations.rename(id, title);
    const live = this.live.get(id);
    if (live) live.meta = { ...live.meta, title, updatedAt: new Date().toISOString() };
    this.notifyList(userId);
    return true;
  }

  setModel(conv: Conversation, model: string) {
    this.store.conversations.setModel(conv.id, model);
    conv.meta = { ...conv.meta, model, updatedAt: new Date().toISOString() };
    this.notifyList(conv.userId);
  }

  /** After an instruction: save the AI history and add the tokens used. */
  finishRun(conv: Conversation, usage: TokenUsage) {
    this.store.database.transaction(() => {
      this.store.conversations.saveHistory(conv.id, conv.history);
      this.store.conversations.addUsage(conv.id, usage);
    });
    const t = conv.meta.tokens;
    conv.meta = {
      ...conv.meta,
      tokens: { input: t.input + usage.input, output: t.output + usage.output, cached: t.cached + usage.cached },
      updatedAt: new Date().toISOString(),
    };
    this.notifyList(conv.userId);
  }

  /** Stops anything running, tells the tabs showing it, and deletes it for good. */
  delete(id: string, userId: number): boolean {
    if (!this.store.conversations.getOwned(id, userId)) return false;
    const live = this.live.get(id);
    this.live.delete(id);
    live?.drop();
    this.store.conversations.delete(id);
    this.notifyList(userId);
    return true;
  }

  /** Stop everything this user has running (logout from the last session, user disabled). */
  stopAllOf(userId: number) {
    for (const c of this.live.values()) if (c.userId === userId && c.busy) c.stop();
  }

  /** The conversation as Markdown, for download. */
  exportMarkdown(id: string, userId: number): { title: string; markdown: string } | null {
    const meta = this.store.conversations.getOwned(id, userId);
    if (!meta) return null;
    const workspace = this.store.workspaces.byId(meta.workspaceId)?.name ?? "unknown";
    const lines = [
      `# ${meta.title}`,
      "",
      `Workspace: ${workspace} · Model: ${meta.model} · Started: ${meta.createdAt} · Tokens: ${meta.tokens.input} in, ${meta.tokens.output} out`,
      "",
    ];
    for (const m of this.store.conversations.fullTimeline(id)) lines.push(...toMarkdown(m));
    return { title: meta.title, markdown: lines.join("\n") };
  }

  /** Delete conversations untouched for longer than the retention period. */
  cleanup() {
    const days = this.store.settings.get().retentionDays;
    const cutoff = new Date(Date.now() - days * 86_400_000).toISOString();
    const users = new Set<number>();
    let n = 0;
    for (const { id, userId } of this.store.conversations.olderThan(cutoff)) {
      const live = this.live.get(id);
      if (live?.busy) continue;
      this.live.delete(id);
      live?.drop();
      this.store.conversations.delete(id);
      users.add(userId);
      n++;
    }
    if (n) {
      this.logger.log(`Deleted ${n} conversation(s) older than ${days} days.`);
      this.audit.record("retention_cleanup", { deleted: n, days });
      for (const u of users) this.notifyList(u);
    }
  }

  private persist(conv: Conversation, seq: number, msg: ServerMessage) {
    try {
      this.store.conversations.appendTimeline(conv.id, seq, msg);
      if (msg.type === "user_message" || msg.type === "reply") this.store.conversations.touch(conv.id);
    } catch (err) {
      // Deleted while running, or the disk is full: the live tabs still get the message.
      this.logger.warn(`could not save to conversation ${conv.id}: ${String(err)}`);
    }
  }
}

function toMarkdown(m: ServerMessage): string[] {
  switch (m.type) {
    case "user_message":
      return [`## You · ${m.at}`, "", m.text, ""];
    case "reply":
      return [`## Outpost${m.status === "stopped" ? " (stopped)" : ""} · ${m.at}`, "", m.text, ""];
    case "step":
      return [`- ${m.step.kind}${m.step.tool ? ` \`${m.step.tool}\`` : ""}: ${m.step.text.split("\n")[0]}`];
    case "approval_request":
      return [`- **Approval asked:** ${m.preview ? `${m.preview.action} \`${m.preview.target}\`` : m.tool}`];
    case "approval_closed":
      return [`- **Approval ${m.outcome}**`];
    case "error":
      return [`- Error: ${m.message}`];
    default:
      return [];
  }
}
