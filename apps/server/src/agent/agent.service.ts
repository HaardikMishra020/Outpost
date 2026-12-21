/**
 * Runs instructions for conversations: the shared agent loop, the guard-checked
 * tools, approvals through the browser, and a full audit trail.
 */
import path from "node:path";
import { Inject, Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import {
  DEFAULT_LIMITS,
  FilesystemBridge,
  filesystemServer,
  GatewayClient,
  GatewayError,
  PathGuard,
  outpostTools,
  runAgent,
  type AgentEvent,
  type AgentTool,
  type Model,
} from "@outpost/agent";
import type { Step, TokenUsage } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import type { Conversation } from "./conversation.js";
import { ConversationsService } from "./conversations.service.js";

@Injectable()
export class AgentService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger("Agent");
  private tools: AgentTool[] = [];
  private bridge?: FilesystemBridge;
  guard!: PathGuard;

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
    private readonly conversations: ConversationsService,
  ) {}

  async onModuleInit() {
    this.guard = await PathGuard.create(this.cfg.allowedRoot);
    this.logger.log(`Allowed folder: ${this.guard.root}`);

    if (this.cfg.mcpFilesystem) {
      const limits = {
        ...DEFAULT_LIMITS,
        ...(this.cfg.writeExtensions.length ? { writeExtensions: this.cfg.writeExtensions } : {}),
      };
      const bridge = new FilesystemBridge(
        filesystemServer(this.guard.root, (line) => this.logger.log(line)),
        this.guard,
        limits,
      );
      try {
        this.tools = await bridge.tools();
        this.bridge = bridge;
        this.logger.log(`Filesystem MCP tools: ${this.tools.map((t) => t.name).join(", ")}`);
        this.logger.log(`File types the agent may write: ${limits.writeExtensions.join(", ")}`);
        return;
      } catch (err) {
        await bridge.close().catch(() => undefined);
        this.logger.warn(`Filesystem MCP server did not start (${String(err)}); using the built-in folder tools only.`);
      }
    }
    this.tools = outpostTools(this.guard);
    this.logger.log(`Tools: ${this.tools.map((t) => t.name).join(", ")}`);
  }

  async onModuleDestroy() {
    await this.bridge?.close();
  }

  get root() {
    return this.guard.root;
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
    const model = conv.meta.model as Model;
    conv.busy = true;
    conv.abort = new AbortController();
    conv.broadcast({ type: "busy", busy: true });
    conv.broadcast({ type: "user_message", text: instruction, at: now() });
    this.conversations.titleFromFirstInstruction(conv, instruction);
    this.conversations.notifyList(conv.userId);
    this.audit.record("instruction", { user, conversation: conv.id, instruction, root: this.root, model });
    const usage: TokenUsage = { input: 0, output: 0, cached: 0 };

    const step = (s: Omit<Step, "at">) => conv.broadcast({ type: "step", step: { ...s, at: now() } });
    const gateway = new GatewayClient({
      baseUrl: this.cfg.gatewayUrl,
      apiKey: this.cfg.apiKey,
      onRetry: (n, ms, err) => {
        this.audit.record("gateway_retry", { user, conversation: conv.id, attempt: n, code: err.code });
        step({ kind: "retry", step: 0, text: `The AI is busy (${err.code}); trying again in ${ms / 1000}s (${n}/3).` });
      },
    });

    try {
      const result = await runAgent({
        gateway,
        tools: this.tools,
        instruction,
        history: conv.history,
        model,
        maxSteps: this.cfg.maxSteps,
        signal: conv.abort.signal,
        approve: async (req) => {
          this.audit.record("approval_requested", { user, conversation: conv.id, tool: req.tool, args: req.args, preview: req.preview });
          const outcome = await conv.requestApproval(req);
          this.audit.record("approval_answered", { user, conversation: conv.id, tool: req.tool, args: req.args, outcome });
          return outcome === "approved";
        },
        onEvent: (e) => {
          if (e.type === "model_reply" && e.usage) {
            usage.input += e.usage.input_tokens ?? 0;
            usage.output += e.usage.output_tokens ?? 0;
            usage.cached += e.usage.cached_tokens ?? 0;
          }
          this.audit.record("agent_event", { user, conversation: conv.id, event: e });
          const s = toStep(e);
          if (s) step(s);
        },
      });
      conv.setHistory(result.history);
      conv.broadcast({ type: "reply", status: result.status, text: result.message, at: now(), usage });
      this.audit.record("reply", { user, conversation: conv.id, status: result.status, text: result.message, steps: result.steps });
    } catch (err) {
      const stopped = conv.abort.signal.aborted;
      const text = stopped
        ? "Stopped."
        : err instanceof GatewayError
          ? `The AI gateway refused the request: ${err.message}`
          : "Something went wrong while talking to the AI. Nothing more was done.";
      if (!stopped) this.logger.warn(`instruction failed: ${String(err)}`);
      this.audit.record("instruction_failed", { user, conversation: conv.id, stopped, error: String(err) });
      conv.broadcast({ type: "reply", status: "stopped", text, at: now(), usage });
    } finally {
      conv.busy = false;
      conv.abort = undefined;
      conv.broadcast({ type: "busy", busy: false });
      this.conversations.finishRun(conv, usage);
      this.conversations.release(conv);
    }
  }

  /** Shown in the browser, relative to the allowed folder. */
  displayRoot() {
    return path.basename(this.root);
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
