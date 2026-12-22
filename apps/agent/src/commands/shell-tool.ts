/**
 * The shell tool (step 8): a real command line, run by bash on the server
 * itself (not in the sandbox), for the work the server is there for:
 * packages, services, configuration, logs.
 *
 * Every line is checked part by part before it runs (checkShell in
 * @outpost/agent): the hard floor and secrets block it, critical parts always
 * ask, the rest is safe, normal or risky like any other change, and the
 * admins' rules can allow, ask or deny it. The approval card shows each part
 * with its verdict. Project scripts still go through run_command, in the
 * sandbox.
 */
import fs from "node:fs/promises";
import { checkShell, defineTool, redactSecrets, type AccessScope, type AgentTool, type PathGuard, type RuleSet, type ShellVerdict, type ToolContext } from "@outpost/agent";
import { z } from "zod";
import { describe } from "./command-tools.js";
import { runOnHost, type RunOutcome } from "./sandbox.js";

export type ShellContext = {
  /** bash on this server. */
  shell: string;
  guard: PathGuard;
  scope: AccessScope;
  /** The rules in force when the call is checked. */
  rules: () => RuleSet;
  home: string;
  maxSeconds: number;
  /** Who commands run as, for the card. */
  user: string;
};

const DEFAULT_SECONDS = 120;
const STREAM_LIMIT = 256 * 1024;
const LABEL: Record<string, string> = { safe: "reads only", normal: "normal", risky: "risky", critical: "always asks" };

const Input = z.object({
  command: z.string().min(1).max(20_000),
  cwd: z.string().max(1_000).default("."),
  timeout_seconds: z.number().int().min(1).max(3_600).optional(),
});
type Args = z.infer<typeof Input>;

type Located = { ok: true; cwd: string; verdict: Exclude<ShellVerdict, { blocked: string }> } | { ok: false; reason: string };

export function shellTool(ctx: ShellContext) {
  const seconds = (a: Args) => Math.min(a.timeout_seconds ?? DEFAULT_SECONDS, ctx.maxSeconds);

  const locate = async (a: Args): Promise<Located> => {
    const dir = await ctx.guard.check(a.cwd || ".");
    if (!dir.ok) return { ok: false, reason: `the folder to run in is not allowed: ${dir.reason}` };
    if (!(await fs.stat(dir.resolved).then((s) => s.isDirectory(), () => false))) return { ok: false, reason: `the folder ${a.cwd} does not exist` };
    const verdict = checkShell(a.command, { root: ctx.guard.root, cwd: dir.resolved, home: ctx.home, scope: ctx.scope, rules: ctx.rules() });
    if ("blocked" in verdict) return { ok: false, reason: verdict.blocked };
    return { ok: true, cwd: dir.resolved, verdict };
  };

  return defineTool({
    name: "shell",
    description:
      `Run a bash command line on the server itself as ${ctx.user} (not sandboxed): packages (apt), services (systemctl), config, logs, anything outside the working folder. ` +
      "Pipes, &&, ; and redirections work; each part is checked before it runs, and changes ask for approval. " +
      "No $(...), backticks, loops or background (&): those always ask or are refused. Non-interactive only (use -y; no editors). " +
      "cwd: folder to start in (default the working folder). For project scripts and tests prefer run_command (sandboxed).",
    input: Input,
    writes: true,
    // The real verdict comes with the preview; until then, the most careful one.
    risk: () => "critical",
    async preview(a) {
      const l = await locate(a);
      if (!l.ok) return { ok: false, reason: l.reason };
      const v = l.verdict;
      const parts = v.parts.length > 1 ? v.parts.map((p) => `• ${p.line}  [${LABEL[p.risk]}${p.reason ? `: ${p.reason}` : ""}]`) : [`Rule: ${v.reason}`];
      return {
        ok: true,
        action: "Run on the server",
        target: a.command.length > 300 || a.command.includes("\n") ? `${a.command.split("\n")[0]!.slice(0, 200)} …` : a.command,
        detail: [
          ...(a.command.length > 300 || a.command.includes("\n") ? [a.command.slice(0, 6_000), ""] : []),
          `Folder: ${l.cwd}`,
          ...parts,
          `Time limit: ${seconds(a)} s`,
          `Runs as ${ctx.user} on the server itself, not in a sandbox. ${v.risk === "safe" ? "" : "Changes outside the working folder and /etc can't be undone."}`.trim(),
        ].join("\n"),
        warning: v.risk === "critical" ? `Always asks: ${v.reason}.` : undefined,
        risk: v.risk,
        subjects: v.subjects,
      };
    },
    async run(a, tc?: ToolContext) {
      // Checked again: the rules, or the files a path leads to, may have changed while the approval was open.
      const l = await locate(a);
      if (!l.ok) return { ok: false, text: `Refused: ${l.reason}.` };
      const stream = streamer(tc);
      let out: RunOutcome;
      try {
        out = await runOnHost({ shell: ctx.shell, line: a.command, cwd: l.cwd, home: ctx.home, timeoutMs: seconds(a) * 1000, signal: tc?.signal, onOutput: stream.push });
      } finally {
        stream.flush();
      }
      const text = describe({ program: "x", args: [] }, out, ctx.guard.root, seconds(a)).replace(/^\$ x\n/, `$ ${a.command.length > 500 ? `${a.command.slice(0, 500)} …` : a.command}\n`);
      return {
        ok: out.code === 0 && !out.ended,
        text,
        command: { command: a.command.length > 300 ? `${a.command.slice(0, 300)} …` : a.command, exitCode: out.code, ended: out.ended, tail: redactSecrets(out.tail).text.slice(-1_500) },
      };
    },
  }) as AgentTool;
}

/** Live output, sent in small batches (as run_command does). */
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

/** bash on this server, or null with the reason. */
export async function findShell(setting: string): Promise<{ path: string; reason?: undefined } | { path: null; reason: string }> {
  if (setting === "off") return { path: null, reason: "turned off (OUTPOST_SHELL=off)" };
  const exists = (p: string) => fs.stat(p).then((s) => s.isFile(), () => false);
  if (setting !== "auto") return (await exists(setting)) ? { path: setting } : { path: null, reason: `${setting} (OUTPOST_SHELL) was not found` };
  if (process.platform !== "win32") {
    for (const p of ["/bin/bash", "/usr/bin/bash"]) if (await exists(p)) return { path: p };
    return { path: null, reason: "bash was not found on this server" };
  }
  // Windows (development): Git's bash. Not System32\bash.exe, which starts WSL.
  const candidates = [
    "C:\\Program Files\\Git\\bin\\bash.exe",
    ...(process.env.PATH ?? "").split(";").filter((d) => d && !/system32/i.test(d)).map((d) => `${d.replace(/\\$/, "")}\\bash.exe`),
  ];
  for (const p of candidates) if (await exists(p)) return { path: p };
  return { path: null, reason: "bash was not found (install Git for Windows, or set OUTPOST_SHELL)" };
}
