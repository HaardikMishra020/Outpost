/**
 * Runs instructions the gateway sends: the shared agent loop, the tools of the
 * conversation's workspace, the permission mode applied to every change,
 * approvals through the gateway, and a full audit trail here on the server.
 *
 * The gateway stores the conversation and passes approvals on; this agent
 * decides what may run. With signed approvals (the default), a change that
 * waits for approval runs only when a passkey this server trusts signed that
 * request, and Auto runs only while a passkey's signed grant lasts; otherwise
 * it works as "Ask for risky only". Every change is checked again here: risk
 * rules, the workspace's limit, the guard inside each tool.
 */
import { randomUUID } from "node:crypto";
import { Inject, Injectable, Logger } from "@nestjs/common";
import {
  capMode,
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
  type ApprovalRequest,
  type Message,
  type Model,
  type PermissionMode,
} from "@outpost/agent";
import type { ApprovalOutcome, GatewayToAgent, ModeState, PasskeyAssertion, Step, TaskEvent } from "@outpost/shared";
import { AuditService } from "./audit.service.js";
import { CONFIG, type AgentConfig } from "./config.js";
import { ProcessSet, processTools } from "./commands/process-tools.js";
import { changeInfo } from "./db/changes.js";
import { AgentStore } from "./db/store.js";
import { PasskeysService } from "./passkeys.service.js";
import { SnapshotsService } from "./snapshots.service.js";
import { WebAuthnError } from "./webauthn.js";
import { WorkspaceError, WorkspacesService, type Runtime } from "./workspaces.service.js";

type Start = Extract<GatewayToAgent, { type: "task_start" }>;
type Running = {
  user: string;
  abort: AbortController;
  mode: ModeState;
  approvals: Map<string, { resolve: (outcome: ApprovalOutcome) => void; challenge: Buffer | null }>;
};

/** Approving was refused; status is HTTP-like. */
export class ApproveError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** The mode for the next step: Auto ends once its time is up; nothing goes above the workspace's limit. */
export function effectiveMode(m: ModeState, now = Date.now()): PermissionMode {
  let mode: PermissionMode = m.mode;
  if (mode === "auto" && (!m.autoUntil || Date.parse(m.autoUntil) <= now)) {
    mode = m.autoReturn && m.autoReturn !== "auto" ? m.autoReturn : "risky";
  }
  return capMode(mode, m.max);
}

@Injectable()
export class TasksService {
  private readonly logger = new Logger("Tasks");
  private readonly running = new Map<string, Running>();

  constructor(
    @Inject(CONFIG) private readonly cfg: AgentConfig,
    private readonly audit: AuditService,
    private readonly workspaces: WorkspacesService,
    private readonly snapshots: SnapshotsService,
    private readonly store: AgentStore,
    private readonly passkeys: PasskeysService,
  ) {}

  get count() {
    return this.running.size;
  }

  setMode(taskId: string, mode: ModeState) {
    const t = this.running.get(taskId);
    if (t) t.mode = mode;
  }

  /** Not approved: rejected, expired or stopped. */
  answer(taskId: string, requestId: string, outcome: Exclude<ApprovalOutcome, "approved">) {
    this.running.get(taskId)?.approvals.get(requestId)?.resolve(outcome);
  }

  /** Approve one waiting change: with signed approvals, only with a valid signature from the task user's passkey. */
  approve(taskId: string, requestId: string, assertion: PasskeyAssertion | undefined) {
    const t = this.running.get(taskId);
    const waiting = t?.approvals.get(requestId);
    if (!t || !waiting) throw new ApproveError(404, "That approval is no longer open.");
    if (waiting.challenge) {
      if (!assertion) throw new ApproveError(403, "Approving needs your passkey on this server.");
      try {
        const key = this.passkeys.check(t.user, waiting.challenge, assertion);
        this.audit.record("approval_signed", { user: t.user, task: taskId, request: requestId, passkey: key.id });
      } catch (err) {
        if (!(err instanceof WebAuthnError)) throw err;
        this.audit.record("signature_refused", { user: t.user, task: taskId, request: requestId, reason: err.message });
        throw new ApproveError(403, err.message);
      }
    }
    waiting.resolve("approved");
  }

  stop(taskId: string) {
    const t = this.running.get(taskId);
    if (!t) return;
    for (const w of t.approvals.values()) w.resolve("stopped");
    t.abort.abort();
  }

  /** The link to the gateway dropped: nothing can be approved or reported, so stop everything. */
  stopAll() {
    for (const id of this.running.keys()) this.stop(id);
  }

  async run(task: Start, send: (e: TaskEvent) => void) {
    const base = { user: task.user, conversation: task.conversationId, task: task.taskId };
    const done = (e: Omit<Extract<TaskEvent, { kind: "done" }>, "kind">) => send({ kind: "done", ...e });
    const usage = { input: 0, output: 0, cached: 0 };
    if (this.running.has(task.taskId)) return;

    let rt: Runtime;
    try {
      rt = await this.workspaces.acquire(task.workspaceId);
    } catch (err) {
      const why = err instanceof WorkspaceError ? err.message : "Its tools did not start.";
      if (!(err instanceof WorkspaceError)) this.logger.warn(`workspace ${task.workspaceId} failed: ${String(err)}`);
      this.audit.record("task_refused", { ...base, workspace: task.workspaceId, reason: why });
      done({ status: "stopped", text: `This conversation's workspace can't be used now. ${why}`, usage });
      return;
    }

    const running: Running = { user: task.user, abort: new AbortController(), mode: task.mode, approvals: new Map() };
    this.running.set(task.taskId, running);
    const workspace = rt.workspace.name;
    const audited = { ...base, workspace };
    this.audit.record("instruction", { ...audited, instruction: task.instruction, model: task.model });
    const step = (s: Omit<Step, "at">) => send({ kind: "message", message: { type: "step", step: { ...s, at: now() } } });
    /** Stops this task's programs; returns a line for the reply when it stopped any. */
    let endProcesses = async (): Promise<string> => "";

    try {
      const undo = await this.snapshots.status(rt.workspace);
      // The mode is read again before every change, so a switch mid-run applies from the next step.
      // Auto also needs this server's own grant (a passkey's signature) while signed approvals are on.
      let unsignedAutoNoted = false;
      const modeNow = (): PermissionMode => {
        const mode = effectiveMode(running.mode);
        if (mode !== "auto" || this.passkeys.autoAllowedUntil(task.user, task.workspaceId)) return mode;
        if (!unsignedAutoNoted) {
          unsignedAutoNoted = true;
          this.audit.record("auto_unsigned", audited);
          step({ kind: "mode", step: 0, text: "Auto was not confirmed with your passkey on this server, so this runs as Ask for risky only." });
        }
        return capMode("risky", running.mode.max);
      };
      const planOnly = modeNow() === "plan";

      // Every write runs between two snapshots and is recorded, so it can be undone.
      // The change is reported right after the tool's result line.
      let recorded: TaskEvent | null = null;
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
      // Programs that keep running belong to this task, and stop when it ends. What they change
      // between steps is recorded before each step, and when they stop, so it can be undone too.
      const procs = rt.commands && !planOnly
        ? new ProcessSet((p) => step({ kind: "note", step: 0, text: `Process ${p.id} (${p.line}) ended with exit code ${p.code ?? "none"}.` }))
        : null;
      const catchUp = async () => {
        if (!procs?.used) return;
        const r = await this.snapshots.catchUp(rt.workspace);
        if (!r) return;
        const change = this.store.changes.create({ id: randomUUID(), conversationId: task.conversationId, workspaceId: rt.workspace.id, tool: "start_process", ...r });
        this.audit.record("change_recorded", { ...audited, change: change.id, tool: "start_process", files: r.files, createdDirs: r.createdDirs });
        send({ kind: "message", message: { type: "change", change: changeInfo(change) } });
      };
      endProcesses = async () => {
        if (!procs) return "";
        const stopped = await procs.stopAll();
        for (const p of stopped) step({ kind: "note", step: 0, text: `Stopped process ${p.id} (${p.line}): the task ended.` });
        await catchUp();
        // Said by Outpost, not the AI, which may believe they still run.
        return stopped.length
          ? `\n\n(Outpost stopped ${stopped.map((p) => `process ${p.id}, ${p.line}`).join("; ")}: programs started by a task stop when it ends.)`
          : "";
      };
      const withProcs = procs ? [...offered, ...processTools(rt.commands!, procs)] : offered;

      const tools: AgentTool[] = withProcs.map((t) =>
        !t.writes
          ? !procs
            ? t
            : {
                ...t,
                run: async (args, ctx) => {
                  await catchUp();
                  const result = await t.run(args, ctx);
                  if (t.name === "stop_process") await catchUp();
                  return result;
                },
              }
          : {
              ...t,
              preview: t.preview?.bind(t),
              risk: t.risk?.bind(t),
              run: async (args, ctx) => {
                await catchUp();
                const { result, recorded: r } = await this.snapshots.around(rt.workspace, rt.guard, t.name, args as Record<string, unknown>, () =>
                  t.run(args, ctx),
                );
                if (r) {
                  const change = this.store.changes.create({
                    id: randomUUID(),
                    conversationId: task.conversationId,
                    workspaceId: rt.workspace.id,
                    tool: t.name,
                    ...r,
                  });
                  this.audit.record("change_recorded", { ...audited, change: change.id, tool: t.name, files: r.files, createdDirs: r.createdDirs });
                  recorded = { kind: "message", message: { type: "change", change: changeInfo(change) } };
                }
                return result;
              },
            },
      );

      const gateway = new GatewayClient({
        baseUrl: this.cfg.gatewayUrl,
        apiKey: this.cfg.apiKey,
        onRetry: (n, ms, err) => {
          this.audit.record("gateway_retry", { ...audited, attempt: n, code: err.code });
          step({ kind: "retry", step: 0, text: `The AI is busy (${err.code}); trying again in ${ms / 1000}s (${n}/3).` });
        },
      });

      const approve = async (req: ApprovalRequest): Promise<boolean | { refused: string }> => {
        const mode = modeNow();
        if (mode === "plan") {
          this.audit.record("mode_refused", { ...audited, tool: req.tool, args: req.args, mode });
          return { refused: "the conversation was switched to Plan only, so nothing may be changed" };
        }
        // Commands carry their own verdict from the fixed rules; without undo, nothing that changes things is "normal".
        const risk = req.risk ? (req.risk === "normal" && !undo.available ? "risky" : req.risk) : riskOf({ name: req.tool, writes: true }, { undo: undo.available });
        if (!needsApproval(mode, risk)) {
          this.audit.record("auto_approved", { ...audited, tool: req.tool, args: req.args, preview: req.preview, mode, risk });
          const what = req.preview ? `${req.preview.action} ${req.preview.target}` : req.tool;
          step({ kind: "auto", step: req.step, tool: req.tool, text: `${what}: ran without asking (${MODE_LABELS[mode]}).` });
          return true;
        }
        const requestId = randomUUID();
        this.audit.record("approval_requested", { ...audited, tool: req.tool, args: req.args, preview: req.preview, mode, risk });
        const challenge = this.passkeys.required ? this.passkeys.newChallenge() : null;
        const outcome = await new Promise<ApprovalOutcome>((resolve) => {
          running.approvals.set(requestId, { resolve, challenge });
          if (running.abort.signal.aborted) return resolve("stopped");
          send({
            kind: "approval",
            requestId,
            request: { step: req.step, tool: req.tool, args: req.args, why: req.why, preview: req.preview },
            undo: undo.available ? { available: true } : { available: false, reason: undo.reason },
            signing: challenge ? { challenge: challenge.toString("base64url"), credentials: this.passkeys.credentials(task.user) } : undefined,
          });
        });
        running.approvals.delete(requestId);
        this.audit.record("approval_answered", { ...audited, tool: req.tool, args: req.args, outcome });
        return outcome === "approved";
      };

      const result = await runAgent({
        gateway,
        tools,
        instruction: task.instruction,
        history: task.history as Message[],
        model: task.model as Model,
        limits: this.workspaces.limitsFor(rt.workspace),
        signal: running.abort.signal,
        rules: planOnly ? [PLAN_RULE] : [],
        approve,
        onEvent: (e) => {
          if (e.type === "model_reply" && e.usage) {
            usage.input += e.usage.input_tokens ?? 0;
            usage.output += e.usage.output_tokens ?? 0;
            usage.cached += e.usage.cached_tokens ?? 0;
          }
          if (e.type === "tool_output") {
            send({ kind: "message", message: { type: "output", step: e.step, tool: e.tool, text: e.text } });
            return;
          }
          if (e.type === "progress") {
            const p = { step: e.step, maxSteps: e.limits.steps, tokens: e.tokens, maxTokens: e.limits.tokens, elapsedMs: e.elapsedMs, maxMinutes: e.limits.minutes };
            send({ kind: "message", message: { type: "progress", progress: p } });
            return;
          }
          this.audit.record("agent_event", { ...audited, event: e });
          const s = toStep(e);
          if (s) step(s);
          if (e.type === "tool_result" && recorded) {
            send(recorded);
            recorded = null;
          }
        },
      });
      const stoppedNote = await endProcesses();
      this.audit.record("reply", { ...audited, status: result.status, text: result.message + stoppedNote, steps: result.steps });
      done({
        status: result.status,
        text: result.message + stoppedNote,
        usage,
        history: result.history,
        proof: result.proof
          ? { command: result.proof.command, exitCode: result.proof.exitCode, http: result.proof.http, tail: result.proof.tail, verified: result.proof.verified, note: result.proof.note }
          : undefined,
      });
    } catch (err) {
      const stopped = running.abort.signal.aborted;
      const text = stopped
        ? "Stopped."
        : err instanceof GatewayError
          ? `The AI gateway refused the request: ${err.message}`
          : "Something went wrong while talking to the AI. Nothing more was done.";
      if (!stopped) this.logger.warn(`instruction failed: ${String(err)}`);
      this.audit.record("instruction_failed", { ...audited, stopped, error: String(err) });
      const stoppedNote = await endProcesses().catch((e) => {
        this.logger.warn(`stopping a task's programs failed: ${String(e)}`);
        return "";
      });
      done({ status: "stopped", text: text + stoppedNote, usage });
    } finally {
      this.running.delete(task.taskId);
      this.workspaces.release(rt);
    }
  }
}

function now() {
  return new Date().toISOString();
}

/** Results shown longer in the chat: program output. */
const LONG_RESULTS = new Set(["run_command", "start_process", "read_process_output", "stop_process", "http_check"]);

function toStep(e: AgentEvent): Omit<Step, "at"> | null {
  switch (e.type) {
    case "model_reply":
      return e.reply.action === "call_tool"
        ? { kind: "thinking", step: e.step, tool: e.reply.tool, text: e.reply.message || `Wants to use ${e.reply.tool}` }
        : null;
    case "tool_call":
      return { kind: "tool_call", step: e.step, tool: e.tool, text: JSON.stringify(e.args) };
    case "tool_result":
      return { kind: e.ok ? "tool_ok" : "tool_error", step: e.step, tool: e.tool, text: e.text.slice(0, LONG_RESULTS.has(e.tool) ? 6_000 : 2_000) };
    case "blocked":
      return { kind: "blocked", step: e.step, tool: e.tool, text: e.reason };
    case "invalid_reply":
      return { kind: "invalid_reply", step: e.step, text: `The AI's answer could not be used (${e.problem}); asking again.` };
    case "sent_back":
      return { kind: "check", step: e.step, text: `Not finished yet: ${e.reason.replace(/^Before finishing: /, "").split(". Fix it")[0]}. Sent back to fix it.` };
    case "compacted":
      return {
        kind: "note",
        step: e.step,
        text: `Shortened ${e.shortened} older step result${e.shortened === 1 ? "" : "s"}${e.dropped ? ` and left out ${e.dropped} earlier messages` : ""} to keep the conversation small.`,
      };
    default:
      return null; // finish and stopped arrive as the reply
  }
}
