/**
 * Runs instructions for conversations: the shared agent loop, the tools of the
 * conversation's workspace, approvals through the browser, and a full audit trail.
 */
import { randomUUID } from "node:crypto";
import { Inject, Injectable, Logger } from "@nestjs/common";
import {
  DEFAULT_DELETE_MAX_FILES,
  deleteTool,
  GatewayClient,
  GatewayError,
  MODE_LABELS,
  needsApproval,
  PLAN_RULE,
  riskOf,
  runAgent,
  type AgentEvent,
  type AgentTool,
  type Model,
} from "@outpost/agent";
import type { ServerMessage, Step, TokenUsage } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { changeInfo } from "../db/changes.js";
import { Store } from "../db/store.js";
import { SnapshotsService } from "../snapshots/snapshots.service.js";
import { WorkspaceError, WorkspacesService, type Runtime } from "../workspaces/workspaces.service.js";
import type { Conversation } from "./conversation.js";
import { ConversationsService } from "./conversations.service.js";

@Injectable()
export class AgentService {
  private readonly logger = new Logger("Agent");

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
    private readonly conversations: ConversationsService,
    private readonly workspaces: WorkspacesService,
    private readonly snapshots: SnapshotsService,
    private readonly store: Store,
  ) {}

  async run(conv: Conversation, user: string, instruction: string) {
    if (conv.busy) {
      conv.broadcast({ type: "error", message: "Outpost is still working on the last instruction." });
      return;
    }
    if (!this.conversations.canStart(conv.userId)) {
      conv.broadcast({ type: "error", message: "You already have instructions running in other conversations. Wait for one to finish." });
      return;
    }
    const model = conv.meta.model as Model;
    let rt: Runtime;
    try {
      rt = await this.workspaces.acquire(conv.meta.workspaceId);
    } catch (err) {
      const why = err instanceof WorkspaceError ? err.message : "Its tools did not start.";
      if (!(err instanceof WorkspaceError)) this.logger.warn(`workspace ${conv.meta.workspaceId} failed: ${String(err)}`);
      conv.broadcast({
        type: "error",
        message: `This conversation's workspace can't be used now. ${why} You can still read and export the conversation.`,
      });
      return;
    }
    if (conv.busy) {
      // Another instruction started while the tools were starting.
      this.workspaces.release(rt);
      conv.broadcast({ type: "error", message: "Outpost is still working on the last instruction." });
      return;
    }
    const workspace = rt.workspace.name;
    const base = { user, conversation: conv.id, workspace };
    conv.busy = true;
    conv.abort = new AbortController();
    conv.broadcast({ type: "busy", busy: true });
    conv.broadcast({ type: "user_message", text: instruction, at: now() });
    this.conversations.titleFromFirstInstruction(conv, instruction);
    this.conversations.notifyList(conv.userId);
    this.audit.record("instruction", { ...base, instruction, model });
    const usage: TokenUsage = { input: 0, output: 0, cached: 0 };
    const undo = await this.snapshots.status(rt.workspace);
    // The mode is read again before every change, so switching it mid-run applies from the next step,
    // and an admin lowering the workspace's limit applies at once.
    const modeNow = () => this.conversations.effectiveMode(conv, this.store.workspaces.byId(rt.workspace.id)?.maxMode ?? "ask");
    const planOnly = modeNow() === "plan";

    // Every approved write runs between two snapshots and is recorded, so it can be undone.
    // The change is shown right after the tool's result line.
    let recordedChange: ServerMessage | null = null;
    // Deleting is offered only where it can be undone, and only in workspaces that allow changes.
    const offered: AgentTool[] = planOnly
      ? rt.tools.filter((t) => !t.writes)
      : rt.workspace.mode === "write" && undo.available
        ? [
            ...rt.tools,
            deleteTool(rt.guard, {
              writeExtensions: rt.workspace.writeExtensions ?? this.workspaces.serverWriteExtensions,
              maxFiles: DEFAULT_DELETE_MAX_FILES,
            }) as AgentTool,
          ]
        : rt.tools;
    const tools: AgentTool[] = offered.map((t) =>
      !t.writes
        ? t
        : {
            ...t,
            preview: t.preview?.bind(t),
            run: async (args) => {
              const { result, recorded } = await this.snapshots.around(rt.workspace, rt.guard, t.name, args as Record<string, unknown>, () =>
                t.run(args),
              );
              if (recorded) {
                const change = this.store.changes.create({
                  id: randomUUID(),
                  conversationId: conv.id,
                  workspaceId: rt.workspace.id,
                  tool: t.name,
                  ...recorded,
                });
                this.audit.record("change_recorded", { ...base, change: change.id, tool: t.name, files: recorded.files, createdDirs: recorded.createdDirs });
                recordedChange = { type: "change", change: changeInfo(change) };
              }
              return result;
            },
          },
    );

    const step = (s: Omit<Step, "at">) => conv.broadcast({ type: "step", step: { ...s, at: now() } });
    const gateway = new GatewayClient({
      baseUrl: this.cfg.gatewayUrl,
      apiKey: this.cfg.apiKey,
      onRetry: (n, ms, err) => {
        this.audit.record("gateway_retry", { ...base, attempt: n, code: err.code });
        step({ kind: "retry", step: 0, text: `The AI is busy (${err.code}); trying again in ${ms / 1000}s (${n}/3).` });
      },
    });

    try {
      const result = await runAgent({
        gateway,
        tools,
        instruction,
        history: conv.history,
        model,
        maxSteps: this.cfg.maxSteps,
        signal: conv.abort.signal,
        rules: planOnly ? [PLAN_RULE] : [],
        approve: async (req) => {
          const mode = modeNow();
          if (mode === "plan") {
            this.audit.record("mode_refused", { ...base, tool: req.tool, args: req.args, mode });
            return { refused: "the conversation was switched to Plan only, so nothing may be changed" };
          }
          const risk = riskOf({ name: req.tool, writes: true }, { undo: undo.available });
          if (!needsApproval(mode, risk)) {
            this.audit.record("auto_approved", { ...base, tool: req.tool, args: req.args, preview: req.preview, mode, risk });
            const what = req.preview ? `${req.preview.action} ${req.preview.target}` : req.tool;
            step({ kind: "auto", step: req.step, tool: req.tool, text: `${what}: ran without asking (${MODE_LABELS[mode]}).` });
            return true;
          }
          this.audit.record("approval_requested", { ...base, tool: req.tool, args: req.args, preview: req.preview });
          const outcome = await conv.requestApproval(req, undo.available ? { available: true } : { available: false, reason: undo.reason });
          this.audit.record("approval_answered", { ...base, tool: req.tool, args: req.args, outcome });
          return outcome === "approved";
        },
        onEvent: (e) => {
          if (e.type === "model_reply" && e.usage) {
            usage.input += e.usage.input_tokens ?? 0;
            usage.output += e.usage.output_tokens ?? 0;
            usage.cached += e.usage.cached_tokens ?? 0;
          }
          this.audit.record("agent_event", { ...base, event: e });
          const s = toStep(e);
          if (s) step(s);
          if (e.type === "tool_result" && recordedChange) {
            conv.broadcast(recordedChange);
            recordedChange = null;
          }
        },
      });
      conv.setHistory(result.history);
      conv.broadcast({ type: "reply", status: result.status, text: result.message, at: now(), usage });
      this.audit.record("reply", { ...base, status: result.status, text: result.message, steps: result.steps });
    } catch (err) {
      const stopped = conv.abort.signal.aborted;
      const text = stopped
        ? "Stopped."
        : err instanceof GatewayError
          ? `The AI gateway refused the request: ${err.message}`
          : "Something went wrong while talking to the AI. Nothing more was done.";
      if (!stopped) this.logger.warn(`instruction failed: ${String(err)}`);
      this.audit.record("instruction_failed", { ...base, stopped, error: String(err) });
      conv.broadcast({ type: "reply", status: "stopped", text, at: now(), usage });
    } finally {
      conv.busy = false;
      conv.abort = undefined;
      conv.broadcast({ type: "busy", busy: false });
      this.conversations.finishRun(conv, usage);
      this.conversations.release(conv);
      this.workspaces.release(rt);
    }
  }

}

function now() {
  return new Date().toISOString();
}

function toStep(e: AgentEvent): Omit<Step, "at"> | null {
  switch (e.type) {
    case "model_reply":
      return e.reply.action === "call_tool"
        ? { kind: "thinking", step: e.step, tool: e.reply.tool, text: e.reply.message || `Wants to use ${e.reply.tool}` }
        : null;
    case "tool_call":
      return { kind: "tool_call", step: e.step, tool: e.tool, text: JSON.stringify(e.args) };
    case "tool_result":
      return { kind: e.ok ? "tool_ok" : "tool_error", step: e.step, tool: e.tool, text: e.text.slice(0, 2_000) };
    case "blocked":
      return { kind: "blocked", step: e.step, tool: e.tool, text: e.reason };
    case "invalid_reply":
      return { kind: "invalid_reply", step: e.step, text: `The AI's answer could not be used (${e.problem}); asking again.` };
    default:
      return null; // finish and stopped arrive as the reply
  }
}
