/**
 * One saved conversation while it is loaded: its messages (the gateway keeps
 * none), whether an instruction is running, the approvals waiting on the user,
 * and the browser tabs showing it. Every timeline entry is saved as it happens.
 *
 * Approvals live only in memory: after a restart they are closed as expired,
 * never offered again.
 */
import { randomUUID } from "node:crypto";
import type { ApprovalRequest, Message } from "@outpost/agent";
import type { ConversationSummary, PasskeyAssertion, PasskeyChallenge, ServerMessage } from "@outpost/shared";
import type { StoredConversation } from "../db/conversations.js";

export type Sink = {
  send(msg: ServerMessage): void;
  /** The conversation went away (deleted): the tab should stop showing it. */
  dropped?(): void;
};
export type ApprovalOutcome = "approved" | "rejected" | "expired" | "stopped";

/** Approving with a signature: the agent checks it first; an error message keeps the approval open. */
export type ApproveCheck = (assertion: PasskeyAssertion | undefined) => Promise<string | null>;
type Pending = { resolve: (outcome: ApprovalOutcome) => void; timer: NodeJS.Timeout; expiresAt: number; check?: ApproveCheck; checking?: boolean };

/** Keep the conversation from growing without bound: oldest turns go first. */
const MAX_HISTORY_MESSAGES = 60;

/** What the browser shows: saved, and replayed when a tab opens the conversation. */
const TIMELINE = new Set<ServerMessage["type"]>([
  "user_message",
  "step",
  "approval_request",
  "approval_closed",
  "reply",
  "error",
  "change",
  "change_undone",
]);
const MAX_TIMELINE = 500;

export type ConversationInit = {
  meta: StoredConversation;
  approvalMs: number;
  history?: Message[];
  timeline?: ServerMessage[];
  nextSeq?: number;
  /** Save one timeline entry. */
  persist?: (seq: number, msg: ServerMessage) => void;
};

export class Conversation {
  meta: StoredConversation;
  history: Message[] = [];
  busy = false;
  abort?: AbortController;
  private readonly approvalMs: number;
  private readonly pending = new Map<string, Pending>();
  private readonly sinks = new Set<Sink>();
  private timeline: ServerMessage[];
  private seq: number;
  private readonly persist?: (seq: number, msg: ServerMessage) => void;

  constructor(init: ConversationInit) {
    this.meta = init.meta;
    this.approvalMs = init.approvalMs;
    this.history = init.history ?? [];
    this.timeline = init.timeline ?? [];
    this.seq = init.nextSeq ?? 1;
    this.persist = init.persist;
  }

  get id() {
    return this.meta.id;
  }
  get userId() {
    return this.meta.userId;
  }

  summary(): ConversationSummary {
    const { userId: _u, autoReturn: _r, ...rest } = this.meta;
    return { ...rest, busy: this.busy };
  }

  attach(sink: Sink) {
    this.sinks.add(sink);
  }
  detach(sink: Sink) {
    this.sinks.delete(sink);
  }
  get listeners() {
    return this.sinks.size;
  }

  broadcast(msg: ServerMessage) {
    // After a shutdown was recorded, a run winding down must not add to the saved timeline.
    if (this.shutDown) return;
    if (TIMELINE.has(msg.type)) {
      this.timeline.push(msg);
      if (this.timeline.length > MAX_TIMELINE) this.timeline.splice(0, this.timeline.length - MAX_TIMELINE);
      this.persist?.(this.seq++, msg);
    }
    for (const s of this.sinks) s.send(msg);
  }

  /** Sent to a tab that opens the conversation, so it shows everything, including open approvals. */
  replay(sink: Sink) {
    for (const m of this.timeline) sink.send(m);
  }

  /** The conversation is gone: tell every tab showing it. */
  drop() {
    this.stop();
    for (const s of [...this.sinks]) s.dropped?.();
    this.sinks.clear();
  }

  /**
   * After a restart: approvals that were open are expired, and an instruction
   * that was running is marked as stopped. Saved like any other entry.
   */
  closeLeftovers(note: string) {
    const open = new Set<string>();
    let running = false;
    for (const m of this.timeline) {
      if (m.type === "approval_request") open.add(m.id);
      if (m.type === "approval_closed") open.delete(m.id);
      if (m.type === "user_message") running = true;
      if (m.type === "reply") running = false;
    }
    for (const id of open) this.broadcast({ type: "approval_closed", id, outcome: "expired" });
    if (running) this.broadcast({ type: "reply", status: "stopped", text: note, at: new Date().toISOString() });
  }

  setHistory(messages: Message[]) {
    let h = messages;
    while (h.length > MAX_HISTORY_MESSAGES) {
      // Drop the oldest user message and everything up to the next user message.
      const next = h.findIndex((m, i) => i > 0 && m.role === "user" && !m.content.startsWith("TOOL RESULT"));
      h = next > 0 ? h.slice(next) : h.slice(h.length - MAX_HISTORY_MESSAGES);
    }
    this.history = h;
  }

  /** Ask the browser(s) to approve one write. Resolves once: approved, rejected, expired or stopped. */
  requestApproval(
    req: ApprovalRequest,
    undo?: { available: boolean; reason?: string },
    signing?: PasskeyChallenge,
    check?: ApproveCheck,
  ): Promise<ApprovalOutcome> {
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + this.approvalMs);
    return new Promise<ApprovalOutcome>((resolve) => {
      const timer = setTimeout(() => this.settle(id, "expired"), this.approvalMs);
      this.pending.set(id, { resolve, timer, expiresAt: expiresAt.getTime(), check });
      this.broadcast({
        type: "approval_request",
        id,
        tool: req.tool,
        args: req.args,
        why: req.why,
        preview: req.preview,
        expiresAt: expiresAt.toISOString(),
        undo,
        signing,
      });
    });
  }

  /**
   * Answer from the browser. Unknown or already-used ids are ignored (single use).
   * Approving is checked by the agent first (the passkey's signature); until it
   * answers the approval can't expire, and if it refuses, the approval stays open.
   * Returns null when done, or why not.
   */
  async answer(id: string, approved: boolean, assertion?: PasskeyAssertion): Promise<string | null> {
    const p = this.pending.get(id);
    if (!p || p.checking) return "That approval is no longer open.";
    if (!approved || !p.check) return this.settle(id, approved ? "approved" : "rejected") ? null : "That approval is no longer open.";
    p.checking = true;
    clearTimeout(p.timer);
    const problem = await p.check(assertion).catch((err: unknown) => (err instanceof Error ? err.message : String(err)));
    p.checking = false;
    if (this.pending.get(id) !== p) return "That approval is no longer open."; // stopped meanwhile
    if (problem) {
      p.timer = setTimeout(() => this.settle(id, "expired"), Math.max(1_000, p.expiresAt - Date.now()));
      return problem;
    }
    this.settle(id, "approved");
    return null;
  }

  /** Stop: reject everything waiting and abort the running instruction. */
  stop() {
    for (const id of [...this.pending.keys()]) this.settle(id, "stopped");
    this.abort?.abort();
  }

  private shutDown = false;

  /**
   * The server is shutting down (e.g. systemctl restart): record it the same way
   * as after a crash, right away and saved, then stop the run quietly.
   */
  shutdown(note: string) {
    const open = [...this.pending];
    this.pending.clear();
    for (const [id, p] of open) {
      clearTimeout(p.timer);
      this.broadcast({ type: "approval_closed", id, outcome: "expired" });
    }
    if (this.busy) this.broadcast({ type: "reply", status: "stopped", text: note, at: new Date().toISOString() });
    this.shutDown = true;
    // Let the waiting run end; nothing it does from here is recorded or sent.
    for (const [, p] of open) p.resolve("stopped");
    this.abort?.abort();
  }

  private settle(id: string, outcome: ApprovalOutcome): boolean {
    const p = this.pending.get(id);
    if (!p) return false;
    this.pending.delete(id);
    clearTimeout(p.timer);
    this.broadcast({ type: "approval_closed", id, outcome });
    p.resolve(outcome);
    return true;
  }
}
