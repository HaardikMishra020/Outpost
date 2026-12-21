/**
 * One conversation per login session: its messages (the gateway keeps none),
 * whether an instruction is running, and the approvals waiting on the user.
 * Every browser tab of the same session sees the same conversation.
 */
import { randomUUID } from "node:crypto";
import type { ApprovalRequest, Message } from "@outpost/agent";
import type { ServerMessage } from "@outpost/shared";

export type Sink = { send(msg: ServerMessage): void };
export type ApprovalOutcome = "approved" | "rejected" | "expired" | "stopped";

type Pending = { resolve: (outcome: ApprovalOutcome) => void; timer: NodeJS.Timeout };

/** Keep the conversation from growing without bound: oldest turns go first. */
const MAX_HISTORY_MESSAGES = 60;

/** What the browser shows, kept for replay on reconnect. */
const TIMELINE = new Set<ServerMessage["type"]>(["user_message", "step", "approval_request", "approval_closed", "reply", "error"]);
const MAX_TIMELINE = 500;

export class Conversation {
  history: Message[] = [];
  busy = false;
  abort?: AbortController;
  private readonly pending = new Map<string, Pending>();
  private readonly sinks = new Set<Sink>();
  private timeline: ServerMessage[] = [];

  constructor(
    readonly sessionToken: string,
    readonly user: string,
    private readonly approvalMs: number,
  ) {}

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
    if (TIMELINE.has(msg.type)) {
      this.timeline.push(msg);
      if (this.timeline.length > MAX_TIMELINE) this.timeline.splice(0, this.timeline.length - MAX_TIMELINE);
    }
    for (const s of this.sinks) s.send(msg);
  }

  /** Sent to a browser that (re)connects, so a reload shows the conversation and any open approval. */
  replay(sink: Sink) {
    for (const m of this.timeline) sink.send(m);
  }

  clearTimeline() {
    this.timeline = [];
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
  requestApproval(req: ApprovalRequest): Promise<ApprovalOutcome> {
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + this.approvalMs);
    return new Promise<ApprovalOutcome>((resolve) => {
      const timer = setTimeout(() => this.settle(id, "expired"), this.approvalMs);
      this.pending.set(id, { resolve, timer });
      this.broadcast({
        type: "approval_request",
        id,
        tool: req.tool,
        args: req.args,
        why: req.why,
        preview: req.preview,
        expiresAt: expiresAt.toISOString(),
      });
    });
  }

  /** Answer from the browser. Unknown or already-used ids are ignored (single use). */
  answer(id: string, approved: boolean): boolean {
    return this.settle(id, approved ? "approved" : "rejected");
  }

  /** Stop: reject everything waiting and abort the running instruction. */
  stop() {
    for (const id of [...this.pending.keys()]) this.settle(id, "stopped");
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
