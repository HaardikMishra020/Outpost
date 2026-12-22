/**
 * run_command and check_environment: Outpost's own command tools. The AI
 * names one program and its arguments (no shell); the fixed rules in
 * @outpost/agent judge it, the permission mode decides whether to ask, and
 * the sandbox runs it. Changes to workspace files are snapshotted like any
 * other change, so they can be undone.
 */
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { cap, classifyCommand, commandLine, defineTool, redactSecrets, type AgentTool, type PathGuard, type ToolContext } from "@outpost/agent";
import { z } from "zod";
import type { RunOutcome, Sandbox } from "./sandbox.js";

export type CommandContext = {
  sandbox: Sandbox;
  guard: PathGuard;
  /** Sites commands may reach in this workspace; empty: none. */
  hosts: string[];
  /** The longest a command may run. */
  maxSeconds: number;
  /** The workspace also has the shell tool, which runs on the server itself (and can install system packages). */
  shell?: boolean;
};

const DEFAULT_SECONDS = 120;
/** Output shown live in the conversation, at most. */
const STREAM_LIMIT = 256 * 1024;

const RunInput = z.object({
  program: z.string().min(1).max(500),
  args: z.array(z.string().max(2_000)).max(100).default([]),
  cwd: z.string().max(1_000).default("."),
  timeout_seconds: z.number().int().min(1).max(3_600).optional(),
});
type RunArgs = z.infer<typeof RunInput>;

/** The folder to run in, and the program when it is a path: both inside the workspace, nothing protected. */
export async function locate(
  ctx: CommandContext,
  a: { program: string; args: string[]; cwd: string },
): Promise<{ ok: true; cwd: string } | { ok: false; reason: string }> {
  const verdict = classifyCommand(a);
  if ("blocked" in verdict) return { ok: false, reason: verdict.blocked };
  const dir = a.cwd === "." || a.cwd === "" ? { ok: true as const, resolved: ctx.guard.root } : await ctx.guard.check(a.cwd);
  if (!dir.ok) return { ok: false, reason: `the folder to run in is not allowed: ${dir.reason}` };
  try {
    if (!(await fs.stat(dir.resolved)).isDirectory()) return { ok: false, reason: `${a.cwd} is not a folder` };
  } catch {
    return { ok: false, reason: `the folder ${a.cwd} does not exist` };
  }
  // A program path is checked by the rules above (inside the workspace, nothing protected). It may be a
  // link out of it, as .venv/bin/python is: running it is fine, the sandbox still applies.
  return { ok: true, cwd: path.relative(ctx.guard.root, dir.resolved) || "." };
}

/** What commands may reach. Without a sandbox nothing can be limited, so say so. */
export function networkText(ctx: CommandContext): string {
  if (ctx.sandbox.kind === "none") return "not limited (no sandbox on this server)";
  return ctx.hosts.length ? `HTTPS to ${ctx.hosts.join(", ")} only` : "none";
}

export function runCommandTool(ctx: CommandContext) {
  const seconds = (a: RunArgs) => Math.min(a.timeout_seconds ?? DEFAULT_SECONDS, ctx.maxSeconds);

  const where = (a: RunArgs) => locate(ctx, a);

  return defineTool({
    name: "run_command",
    description:
      "Run one program in the workspace, no shell (no pipes, &&, ;, redirection: one step per call). " +
      "program: a name (python3, pip, pytest, node, npm, git, ls) or a workspace path (.venv/bin/python). " +
      `Default limit ${DEFAULT_SECONDS} s. Returns exit code and output. Network: ${networkText(ctx)}. ` +
      "For Python packages make a venv first (python3 -m venv .venv, then .venv/bin/pip install ...).",
    input: RunInput,
    writes: true,
    risk(a) {
      const v = classifyCommand(a);
      return "blocked" in v ? "risky" : v.risk;
    },
    async preview(a) {
      const w = await where(a);
      if (!w.ok) return { ok: false, reason: w.reason };
      const v = classifyCommand(a);
      const why = "blocked" in v ? "" : v.reason;
      return {
        ok: true,
        action: "Run command",
        target: commandLine(a),
        detail: [
          `Folder: ${w.cwd}`,
          `Network: ${networkText(ctx)}`,
          `Time limit: ${seconds(a)} s`,
          `Rule: ${why}`,
          ctx.sandbox.kind === "none" ? "No sandbox on this server: it runs with the agent's own access." : "In the sandbox: only this workspace can be changed.",
        ].join("\n"),
        warning: ctx.sandbox.kind === "none" ? "This server runs commands without a sandbox (development setting)." : undefined,
      };
    },
    async run(a, tc?: ToolContext) {
      const w = await where(a);
      if (!w.ok) return { ok: false, text: `Refused: ${w.reason}.` };
      const stream = streamer(tc);
      let out: RunOutcome;
      try {
        out = await ctx.sandbox.run({
          root: ctx.guard.root,
          cwd: w.cwd,
          program: a.program,
          args: a.args,
          timeoutMs: seconds(a) * 1000,
          hosts: ctx.hosts,
          signal: tc?.signal,
          onOutput: stream.push,
        });
      } finally {
        stream.flush();
      }
      return {
        ok: out.code === 0 && !out.ended,
        text: describe(a, out, ctx.guard.root, seconds(a)),
        // The agent's own record, for the proof attached when the task finishes.
        command: { command: commandLine(a) + (a.cwd && a.cwd !== "." ? ` (in ${a.cwd})` : ""), exitCode: out.code, ended: out.ended, tail: redactSecrets(out.tail.split(ctx.guard.root).join(".")).text.slice(-1_500) },
      };
    },
  }) as AgentTool;
}

/** Live output, sent in small batches. */
function streamer(tc?: ToolContext) {
  let buf = "";
  let sent = 0;
  let timer: NodeJS.Timeout | undefined;
  const flush = () => {
    clearTimeout(timer);
    timer = undefined;
    if (!buf || !tc?.output) return;
    const room = STREAM_LIMIT - sent;
    if (room > 0) tc.output(redactSecrets(buf.slice(0, room)).text + (buf.length > room ? "\n… (more output; only the end is kept)\n" : ""));
    sent += buf.length;
    buf = "";
  };
  return {
    push: (text: string) => {
      if (sent >= STREAM_LIMIT) return;
      buf += text;
      if (buf.length > 4_096) flush();
      else timer ??= setTimeout(flush, 300);
    },
    flush,
  };
}

/** What the AI is told: exit code, time, the start and end of the output, cleaned. */
export function describe(a: { program: string; args: string[] }, out: RunOutcome, root: string, limit: number): string {
  const clean = (s: string) => redactSecrets(s.split(root).join(".")).text;
  const lines = [`$ ${commandLine(a)}`];
  if (out.ended === "timeout") lines.push(`Stopped: it ran past the time limit of ${limit} s.`);
  else if (out.ended === "stopped") lines.push("Stopped by the user.");
  else if (out.ended === "too-much-output") lines.push("Stopped: it wrote too much output.");
  lines.push(`Exit code: ${out.code ?? "none"} (${(out.ms / 1000).toFixed(1)} s)`);
  if (out.network && (out.network.allowed.length || out.network.refused.length)) {
    lines.push(`Network: reached ${out.network.allowed.join(", ") || "nothing"}${out.network.refused.length ? `; refused ${out.network.refused.join(", ")}` : ""}`);
  }
  const n = out.chars;
  if (!n) lines.push("(no output)");
  else if (n <= out.tail.length) lines.push(clean(out.tail));
  else if (n <= out.head.length + out.tail.length) lines.push(clean(out.head + out.tail.slice(out.head.length + out.tail.length - n)));
  else lines.push(clean(out.head), `… (${n - out.head.length - out.tail.length} characters left out) …`, clean(out.tail));
  return cap(lines.join("\n"), 14_000);
}

export function checkEnvironmentTool(ctx: CommandContext) {
  return defineTool({
    name: "check_environment",
    description: "What this server offers for running code: OS, Python, venv, pip, Node, git, disk, network. Use it first.",
    input: z.object({}),
    writes: false,
    async run(_a, tc?: ToolContext) {
      const lines = [`OS: ${os.type()} ${os.release()} (${os.arch()})`];
      lines.push(`Sandbox: ${ctx.sandbox.kind === "bwrap" ? "bubblewrap (only the workspace can be changed)" : "none (development setting)"}`);
      lines.push(`Network for commands: ${networkText(ctx)}`);
      try {
        const s = await fs.statfs(ctx.guard.root);
        lines.push(`Free disk in the workspace: ${((s.bavail * s.bsize) / 1024 ** 3).toFixed(1)} GB`);
      } catch {
        // not available on every system
      }
      const py = process.platform === "win32" ? "python" : "python3";
      const probes: [string, string, string[]][] = [
        ["Python", py, ["--version"]],
        ["venv and pip for Python", py, ["-c", "import venv, ensurepip; print('available')"]],
        ["pip", py, ["-m", "pip", "--version"]],
        ["Node.js", "node", ["--version"]],
        ["git", "git", ["--version"]],
      ];
      for (const [label, program, args] of probes) {
        try {
          const r = await ctx.sandbox.run({ root: ctx.guard.root, cwd: ".", program, args, timeoutMs: 15_000, hosts: [], signal: tc?.signal });
          const said = (r.head || r.tail).trim().split(/\r?\n/)[0]?.slice(0, 200) ?? "";
          lines.push(`${label}: ${r.code === 0 ? said || "yes" : `not available${said ? ` (${said})` : ""}`}`);
        } catch (err) {
          lines.push(`${label}: could not check (${String(err).slice(0, 100)})`);
        }
      }
      lines.push(
        ctx.shell
          ? "System packages: install a missing one with the shell tool (e.g. apt-get install -y <name>). It runs on the server itself, not in this sandbox, and asks the user first; once installed, run_command can use it."
          : "System packages can't be installed from here: if something is missing, tell the user what an admin should install.",
      );
      return { ok: true, text: lines.join("\n") };
    },
  }) as AgentTool;
}
