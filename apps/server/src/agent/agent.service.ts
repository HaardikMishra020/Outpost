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
} from "@outpost/agent";
import type { Step } from "@outpost/shared";
import { AuditService } from "../audit/audit.service.js";
import { CONFIG, type ServerConfig } from "../config.js";
import { Conversation } from "./conversation.js";

@Injectable()
export class AgentService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger("Agent");
  private readonly conversations = new Map<string, Conversation>();
  private tools: AgentTool[] = [];
  private bridge?: FilesystemBridge;
  guard!: PathGuard;

  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly audit: AuditService,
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

  conversationFor(sessionToken: string, user: string): Conversation {
    let c = this.conversations.get(sessionToken);
    if (!c) {
      c = new Conversation(sessionToken, user, this.cfg.approvalSeconds * 1000);
      this.conversations.set(sessionToken, c);
    }
    return c;
  }

  allConversations() {
    return this.conversations.values();
  }

  endConversation(sessionToken: string) {
    const c = this.conversations.get(sessionToken);
    c?.stop();
    this.conversations.delete(sessionToken);
  }

  reset(conv: Conversation) {
    if (conv.busy) return conv.broadcast({ type: "error", message: "Stop the running instruction first." });
    conv.setHistory([]);
    conv.clearTimeline();
    this.audit.record("conversation_reset", { user: conv.user });
    conv.broadcast({ type: "reset_done" });
  }

  async run(conv: Conversation, instruction: string) {
    if (conv.busy) {
      conv.broadcast({ type: "error", message: "Outpost is still working on the last instruction." });
      return;
    }
    conv.busy = true;
    conv.abort = new AbortController();
    conv.broadcast({ type: "busy", busy: true });
    conv.broadcast({ type: "user_message", text: instruction, at: now() });
    this.audit.record("instruction", { user: conv.user, instruction, root: this.root, model: this.cfg.model });

    const step = (s: Omit<Step, "at">) => conv.broadcast({ type: "step", step: { ...s, at: now() } });
    const gateway = new GatewayClient({
      baseUrl: this.cfg.gatewayUrl,
      apiKey: this.cfg.apiKey,
      onRetry: (n, ms, err) => {
        this.audit.record("gateway_retry", { user: conv.user, attempt: n, code: err.code });
        step({ kind: "retry", step: 0, text: `The AI is busy (${err.code}); trying again in ${ms / 1000}s (${n}/3).` });
      },
    });

    try {
      const result = await runAgent({
        gateway,
        tools: this.tools,
        instruction,
        history: conv.history,
        model: this.cfg.model,
        maxSteps: this.cfg.maxSteps,
        signal: conv.abort.signal,
        approve: async (req) => {
          this.audit.record("approval_requested", { user: conv.user, tool: req.tool, args: req.args, preview: req.preview });
          const outcome = await conv.requestApproval(req);
          this.audit.record("approval_answered", { user: conv.user, tool: req.tool, args: req.args, outcome });
          return outcome === "approved";
        },
        onEvent: (e) => {
          this.audit.record("agent_event", { user: conv.user, event: e });
          const s = toStep(e);
          if (s) step(s);
        },
      });
      conv.setHistory(result.history);
      conv.broadcast({ type: "reply", status: result.status, text: result.message, at: now() });
      this.audit.record("reply", { user: conv.user, status: result.status, text: result.message, steps: result.steps });
    } catch (err) {
      const stopped = conv.abort.signal.aborted;
      const text = stopped
        ? "Stopped."
        : err instanceof GatewayError
          ? `The AI gateway refused the request: ${err.message}`
          : "Something went wrong while talking to the AI. Nothing more was done.";
      if (!stopped) this.logger.warn(`instruction failed: ${String(err)}`);
      this.audit.record("instruction_failed", { user: conv.user, stopped, error: String(err) });
      conv.broadcast({ type: "reply", status: "stopped", text, at: now() });
    } finally {
      conv.busy = false;
      conv.abort = undefined;
      conv.broadcast({ type: "busy", busy: false });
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
