/**
 * Starts instructions on the server's agent and relays what happens: steps
 * and changes to the conversation, approval requests to the browser and the
 * answers back. The gateway keeps the conversation and records who asked and
 * who approved; the agent runs the loop, the tools and the permission mode,
 * and has the final say on every change.
 */
import { randomUUID } from "node:crypto";
import { Injectable, Logger, type OnModuleInit } from "@nestjs/common";
import type { ApprovalRequest, Message } from "@outpost/agent";
import type { ModeState, TaskEvent, TokenUsage } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { WorkspacesService } from "../workspaces/workspaces.service.js";
import { AgentError, AgentLinkService, NOT_CONNECTED } from "./agent-link.service.js";
import type { Conversation } from "./conversation.js";
import { ConversationsService } from "./conversations.service.js";

@Injectable()
export class AgentService implements OnModuleInit {
  private readonly logger = new Logger("Agent");
  /** Running instructions, by conversation: their task id on the agent. */
  private readonly running = new Map<string, { taskId: string; conv: Conversation }>();

  constructor(
    private readonly audit: AuditService,
    private readonly conversations: ConversationsService,
    private readonly workspaces: WorkspacesService,
    private readonly link: AgentLinkService,
  ) {}

  onModuleInit() {
    // A mode switch, Auto ending or a workspace's limit changing applies from the agent's next step.
    this.conversations.onModeChange((id) => {
      const r = this.running.get(id);
      if (r) this.link.taskMode(r.taskId, this.modeState(r.conv));
    });
    this.workspaces.onChange(() => {
      for (const r of this.running.values()) this.link.taskMode(r.taskId, this.modeState(r.conv));
    });
  }

  private modeState(conv: Conversation): ModeState {
    const max = this.workspaces.byId(conv.meta.workspaceId)?.maxMode ?? "ask";
    this.conversations.effectiveMode(conv, max); // ends an Auto whose time is up
    return { mode: conv.meta.mode, autoUntil: conv.meta.autoUntil, autoReturn: conv.meta.autoReturn, max };
  }

  async run(conv: Conversation, user: string, instruction: string) {
    if (conv.busy) {
      conv.broadcast({ type: "error", message: "Outpost is still working on the last instruction." });
      return;
    }
    if (!this.conversations.canStart(conv.userId)) {
      conv.broadcast({ type: "error", message: "You already have instructions running in other conversations. Wait for one to finish." });
      return;
    }
    const workspace = this.workspaces.byId(conv.meta.workspaceId);
    const why = !workspace ? "It no longer exists." : workspace.archived ? "It is archived." : !this.link.connected ? NOT_CONNECTED : null;
    if (why || !workspace) {
      conv.broadcast({ type: "error", message: `This conversation's workspace can't be used now. ${why} You can still read and export the conversation.` });
      return;
    }

    const taskId = randomUUID();
    const base = { user, conversation: conv.id, workspace: workspace.name, task: taskId };
    conv.busy = true;
    conv.abort = new AbortController();
    this.running.set(conv.id, { taskId, conv });
    conv.broadcast({ type: "busy", busy: true });
    conv.broadcast({ type: "user_message", text: instruction, at: now() });
    this.conversations.titleFromFirstInstruction(conv, instruction);
    this.conversations.notifyList(conv.userId);
    this.audit.record("instruction", { ...base, instruction, model: conv.meta.model });
    let usage: TokenUsage = { input: 0, output: 0, cached: 0 };

    try {
      await new Promise<void>((resolve) => {
        const report = (e: TaskEvent) => {
          switch (e.kind) {
            case "message":
              // Only what a task may add to a conversation.
              if (e.message.type === "step" || e.message.type === "change" || e.message.type === "output" || e.message.type === "progress") conv.broadcast(e.message);
              break;
            case "approval":
              this.audit.record("approval_requested", { ...base, tool: e.request.tool, args: e.request.args, preview: e.request.preview });
              // Approving goes to the agent first, with the passkey's signature; it has the final say.
              void conv
                .requestApproval(e.request as ApprovalRequest, e.undo, e.signing, async (assertion) => {
                  try {
                    await this.link.request("approve", { taskId, requestId: e.requestId, assertion }, { waitForResume: true });
                    return null;
                  } catch (err) {
                    this.audit.record("approval_refused_by_agent", { ...base, tool: e.request.tool, reason: (err as Error).message });
                    return err instanceof AgentError ? err.message : "The server's agent did not accept the approval.";
                  }
                })
                .then((outcome) => {
                  this.audit.record("approval_answered", { ...base, tool: e.request.tool, args: e.request.args, outcome, signed: !!e.signing && outcome === "approved" });
                  if (outcome !== "approved") this.link.taskApproval(taskId, e.requestId, outcome);
                });
              break;
            case "done":
              // An approval still open (the link dropped while it waited) can no longer be used.
              conv.stop();
              usage = e.usage;
              if (e.history) conv.setHistory(e.history as Message[]);
              conv.broadcast({ type: "reply", status: e.status, text: e.text, at: now(), usage, proof: e.proof });
              this.audit.record("reply", { ...base, status: e.status, text: e.text, proof: e.proof });
              resolve();
              break;
          }
        };
        conv.abort!.signal.addEventListener("abort", () => this.link.taskStop(taskId), { once: true });
        const started = this.link.startTask(
          {
            taskId,
            conversationId: conv.id,
            workspaceId: workspace.id,
            user,
            instruction,
            model: conv.meta.model,
            history: conv.history,
            mode: this.modeState(conv),
          },
          report,
        );
        if (!started) report({ kind: "done", status: "stopped", text: `${NOT_CONNECTED} Nothing was done.`, usage });
      });
    } catch (err) {
      this.logger.warn(`instruction failed: ${String(err)}`);
      conv.broadcast({ type: "reply", status: "stopped", text: "Something went wrong. Nothing more was done.", at: now(), usage });
    } finally {
      this.running.delete(conv.id);
      conv.busy = false;
      conv.abort = undefined;
      conv.broadcast({ type: "busy", busy: false });
      this.conversations.finishRun(conv, usage);
      this.conversations.release(conv);
    }
  }
}

function now() {
  return new Date().toISOString();
}
