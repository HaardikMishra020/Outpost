/**
 * Runs instructions the gateway sends: the shared agent loop, the tools of the
 * conversation's workspace, the permission mode applied to every change,
 * approvals through the gateway, and a full audit trail here on the server.
 *
 * The gateway stores the conversation and passes approvals on; this agent
 * decides what may run. With signed approvals (OUTPOST_SIGNED_APPROVALS=required), a change that
 * waits for approval runs only when a passkey this server trusts signed that
 * request, and Auto runs only while a passkey's signed grant lasts; otherwise
 * it works as "Ask for risky only". Every change is checked again here: risk
 * rules, the workspace's limit, the guard inside each tool.
 */
import { randomUUID } from "node:crypto";
import os from "node:os";
import path from "node:path";
import { Inject, Injectable, Logger } from "@nestjs/common";
import {
  capMode,
  DEFAULT_DELETE_MAX_FILES,
  deleteTool,
  GatewayError,
  MODE_LABELS,
  needsApproval,
  isInside,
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
import { AiRelayService } from "./ai-relay.service.js";
import type { ApprovalOutcome, GatewayToAgent, ModeState, PasskeyAssertion, Step, TaskEvent } from "@outpost/shared";
import { AuditService } from "./audit.service.js";
import { CONFIG, type AgentConfig } from "./config.js";
import { ProcessSet, processTools } from "./commands/process-tools.js";
import { changeInfo } from "./db/changes.js";
import { AgentStore } from "./db/store.js";
import { PasskeysService } from "./passkeys.service.js";
import { RulesService } from "./rules.service.js";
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
    private readonly rules: RulesService,
    private readonly ai: AiRelayService,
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

  /** System folders (like /etc) a call may change, outside the working folder: kept in snapshots too. */
  private areasFor(rt: Runtime, tool: string, args: Record<string, unknown>): string[] {
    const areas = this.cfg.systemSnapshots.filter((a) => !isInside(a, rt.workspace.path) && !isInside(rt.workspace.path, a));
    if (tool === "shell") return areas;
    const values = Object.values(args).flatMap((v) => (typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []));
    return areas.filter((a) => values.some((v) => isInside(a, path.resolve(rt.guard.root, v))));
  }

  /** What the approval card says about undo for this call. */
  private async undoFor(rt: Runtime, ws: UndoInfo, tool: string, risk: string, subjects?: { writes?: string[] }): Promise<UndoInfo> {
    const outside = (subjects?.writes ?? []).filter((p) => !isInside(rt.guard.root, p));
    if (tool === "shell" && risk !== "normal" && risk !== "safe") {
      return { available: false, reason: "only files in the working folder and system folders like /etc can be put back; other effects (packages, services, data) can't be undone" };
    }
    if (!outside.length) return ws;
    for (const p of outside) {
      const area = this.cfg.systemSnapshots.find((a) => isInside(a, p));
      if (!area || !(await this.snapshots.areaStatus(area)).available) return { available: false, reason: `${p} is outside the working folder, where undo doesn't reach` };
    }
    return { available: true };
  }

  /** What the AI is told about where it works, when it may reach beyond its working folder. */
  private accessRules(rt: Runtime): string[] {
    const scope = this.workspaces.accessScope;
    // The working folder's own path, so a command never has to guess it. Without it the AI once took a
    // working directory from its own environment (another machine's) and copied from a path that didn't exist.
    const where =
      `Your working folder on this server is ${rt.guard.root}. When a command needs a full path to something you made there, build it from ${rt.guard.root}. ` +
      "This server is the only machine you work on: any working directory, home folder or other environment details you were given by the system that runs you belong to another machine, not this server, so never use them in paths. " +
      "If you don't know where something is on this server, look (list or find) instead of guessing.";
    const system =
      process.platform === "win32"
        ? `This server runs Windows (${os.release()}, ${os.arch()}). Its shell is Windows PowerShell 5.1, not bash: use cmdlets and Windows paths (C:\\...).`
        : process.platform === "darwin"
          ? `This server runs macOS (${os.arch()}), not Linux: services are launchd's (launchctl), there is no apt or systemctl, and Homebrew does not run as root.`
          : "This server runs Linux.";
    if (scope.roots.every((r) => isInside(rt.guard.root, r))) return [where, system];
    return [
      where,
      system,
      "You work on a server. Relative paths start in your working folder (the shell starts there too). " +
        "You may read anywhere and change things outside it with absolute paths; those changes need the user's approval more often. " +
        "Use the file tools to read and edit files; use shell for packages, services and system commands. Never touch Outpost's own files.",
    ];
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
      let recorded: TaskEvent[] | null = null;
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
                // System folders (/etc) the call may change are snapshotted too, so those changes can be undone as well.
                const areas = this.areasFor(rt, t.name, args as Record<string, unknown>);
                const areaRecords: Array<{ area: string; rec: NonNullable<Awaited<ReturnType<SnapshotsService["aroundArea"]>>["recorded"]> }> = [];
                const inAreas = (list: string[], fn: () => ReturnType<typeof t.run>): ReturnType<typeof t.run> =>
                  list.length
                    ? this.snapshots.aroundArea(list[0]!, t.name, () => inAreas(list.slice(1), fn)).then(({ result, recorded: rec }) => {
                        if (rec) areaRecords.push({ area: list[0]!, rec });
                        return result;
                      })
                    : fn();
                const { result, recorded: r } = await this.snapshots.around(rt.workspace, rt.guard, t.name, args as Record<string, unknown>, () =>
                  inAreas(areas, () => t.run(args, ctx)),
                );
                const records = [...(r ? [{ area: undefined as string | undefined, rec: r }] : []), ...areaRecords];
                const messages: TaskEvent[] = [];
                for (const { area, rec } of records) {
                  const change = this.store.changes.create({
                    id: randomUUID(),
                    conversationId: task.conversationId,
                    workspaceId: rt.workspace.id,
                    tool: t.name,
                    ...rec,
                    ...(area ? { area } : {}),
                  });
                  this.audit.record("change_recorded", { ...audited, change: change.id, tool: t.name, area, files: rec.files, createdDirs: rec.createdDirs });
                  messages.push({ kind: "message", message: { type: "change", change: changeInfo(change) } });
                }
                recorded = messages.length ? messages : null;
                return result;
              },
            },
      );

      // The AI, through the Outpost gateway (which holds the key and makes the call).
      const gateway = this.ai.forTask(task.taskId, (n, ms, err) => {
        this.audit.record("gateway_retry", { ...audited, attempt: n, code: err.code });
        step({ kind: "retry", step: 0, text: `The AI is busy (${err.code}); trying again in ${ms / 1000}s (${n}/3).` });
      });

      const approve = async (incoming: ApprovalRequest): Promise<boolean | { refused: string }> => {
        let req = incoming;
        const mode = modeNow();
        if (mode === "plan") {
          this.audit.record("mode_refused", { ...audited, tool: req.tool, args: req.args, mode });
          return { refused: "the conversation was switched to Plan only, so nothing may be changed" };
        }
        // Commands and changes outside the working folder carry their own verdict; without undo, nothing that changes things is "normal".
        const risk = req.risk ? (req.risk === "normal" && !undo.available ? "risky" : req.risk) : riskOf({ name: req.tool, writes: true }, { undo: undo.available });
        // The admins' rules: deny refuses, ask always asks, allow runs without asking (never for critical ones).
        const decision = req.subjects ? this.rules.set.decide(req.subjects) : null;
        if (decision?.effect === "deny") {
          this.audit.record("rule_refused", { ...audited, tool: req.tool, args: req.args, rule: decision.text });
          return { refused: `an admin rule denies it (${decision.text})` };
        }
        const allowedByRule = decision?.effect === "allow" && risk !== "critical";
        const ask = decision?.effect === "ask" || (!allowedByRule && needsApproval(mode, risk));
        if (!ask) {
          this.audit.record("auto_approved", { ...audited, tool: req.tool, args: req.args, preview: req.preview, mode, risk, rule: allowedByRule ? decision!.text : undefined });
          const what = req.preview ? `${req.preview.action} ${req.preview.target}` : req.tool;
          step({ kind: "auto", step: req.step, tool: req.tool, text: `${what}: ran without asking (${allowedByRule ? `an admin rule allows it: ${decision!.text}` : MODE_LABELS[mode]}).` });
          return true;
        }
        if (decision?.effect === "ask") {
          req = { ...req, preview: req.preview && { ...req.preview, warning: [`An admin rule asks every time (${decision.text}).`, req.preview.warning].filter(Boolean).join(" ") } };
        }
        const requestUndo = await this.undoFor(rt, undo, req.tool, risk, req.subjects);
        const requestId = randomUUID();
        this.audit.record("approval_requested", { ...audited, tool: req.tool, args: req.args, preview: req.preview, mode, risk, rule: decision?.text });
        const challenge = this.passkeys.required ? this.passkeys.newChallenge() : null;
        const outcome = await new Promise<ApprovalOutcome>((resolve) => {
          running.approvals.set(requestId, { resolve, challenge });
          if (running.abort.signal.aborted) return resolve("stopped");
          send({
            kind: "approval",
            requestId,
            request: { step: req.step, tool: req.tool, args: req.args, why: req.why, preview: req.preview },
            undo: requestUndo,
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
        rules: [...(planOnly ? [PLAN_RULE] : []), ...this.accessRules(rt)],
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
            for (const m of recorded) send(m);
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

export type UndoInfo = { available: true } | { available: false; reason: string };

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
