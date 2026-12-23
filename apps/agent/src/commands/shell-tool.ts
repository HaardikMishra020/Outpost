/**
 * The shell tool (step 8): a real command line, run by bash (PowerShell on
 * Windows) on the server itself (not in the sandbox), for the work the server is there for:
 * packages, services, configuration, logs.
 *
 * Every line is checked part by part before it runs (checkShell in
 * @outpost/agent): the hard floor and secrets block it, critical parts always
 * ask, the rest is safe, normal or risky like any other change, and the
 * admins' rules can allow, ask or deny it. The approval card shows each part
 * with its verdict. Project scripts still go through run_command, in the
 * sandbox.
 */
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { checkPowerShell, checkShell, defineTool, parseShell, psCopySources, psRemovingParts, redactSecrets, type AccessScope, type AgentTool, type PathGuard, type RuleSet, type ShellVerdict, type ToolContext } from "@outpost/agent";
import { z } from "zod";
import { describe } from "./command-tools.js";
import { POWERSHELL_MAX, runOnHost, type RunOutcome, type ShellKind } from "./sandbox.js";

export type ShellContext = {
  /** bash on this server, or powershell.exe on Windows. */
  shell: string;
  /** Which language the line is in: it decides who checks it. Default bash. */
  kind?: ShellKind;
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

type Located = { ok: true; cwd: string; verdict: Exclude<ShellVerdict, { blocked: string }>; missing: Missing[] } | { ok: false; reason: string };

export function shellTool(ctx: ShellContext) {
  const ps = ctx.kind === "powershell";
  const seconds = (a: Args) => Math.min(a.timeout_seconds ?? DEFAULT_SECONDS, ctx.maxSeconds);

  const locate = async (a: Args): Promise<Located> => {
    const dir = await ctx.guard.check(a.cwd || ".");
    if (!dir.ok) return { ok: false, reason: `the folder to run in is not allowed: ${dir.reason}` };
    if (!(await fs.stat(dir.resolved).then((s) => s.isDirectory(), () => false))) return { ok: false, reason: `the folder ${a.cwd} does not exist` };
    if (ps && a.command.length > POWERSHELL_MAX) return { ok: false, reason: `the line is longer than ${POWERSHELL_MAX} characters; write a file with write_file, or split it` };
    const place = { root: ctx.guard.root, cwd: dir.resolved, home: ctx.home, scope: ctx.scope, rules: ctx.rules() };
    const verdict = ps ? checkPowerShell(a.command, place, process.env) : checkShell(a.command, place);
    if ("blocked" in verdict) return { ok: false, reason: verdict.blocked };
    const missing = ps
      ? psCopySources(a.command, dir.resolved, ctx.home, process.env).filter((m) => !fsSync.existsSync(m.path))
      : missingSources(a.command, dir.resolved, ctx.home);
    // Nothing earlier in the line could make it: the copy can only fail, and whatever runs before it
    // (an rm -rf of the destination, say) would run for nothing. Refused before anyone is asked.
    const sure = missing.find((m) => !m.mayBeMade);
    if (sure) return { ok: false, reason: `${sure.program} would read ${sure.path}, which does not exist on this server; nothing was run. Find the right path first (${ps ? "Get-ChildItem" : "ls, find"}) instead of guessing` };
    return { ok: true, cwd: dir.resolved, verdict, missing };
  };

  return defineTool({
    name: "shell",
    description: ps
      ? `Run a Windows PowerShell 5.1 command line on the server itself as ${ctx.user} (not sandboxed): programs (winget, Install-WindowsFeature), services, config, event logs, anything outside the working folder. ` +
        "Join commands with ; or |. Each part is checked before it runs, and changes ask for approval; it stops at the first cmdlet that fails. " +
        "Use plain cmdlets with literal arguments: assignments, $(...), (...), script blocks, [Type]:: calls and aliases for them always ask. " +
        "No && or ||, and no 2>&1 (errors are captured already). Non-interactive only. cwd: folder to start in (default the working folder)."
      : `Run a bash command line on the server itself as ${ctx.user} (not sandboxed): packages (apt), services (systemctl), config, logs, anything outside the working folder. ` +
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
          ...l.missing.map((m) => `⚠ ${m.program} reads ${m.path}, which does not exist yet (only an earlier part of this line could make it)`),
          `Time limit: ${seconds(a)} s`,
          `Runs as ${ctx.user} on the server itself, not in a sandbox. ${v.risk === "safe" ? "" : `Changes outside the working folder${process.platform === "linux" ? " and /etc" : ""} can't be undone.`}`.trim(),
        ].join("\n"),
        warning: v.risk === "critical" ? `Always asks: ${v.reason}.` : l.missing.length ? `It reads ${l.missing.map((m) => m.path).join(", ")}, which does not exist yet.` : undefined,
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
        out = await runOnHost({ shell: ctx.shell, kind: ctx.kind, line: a.command, cwd: l.cwd, home: ctx.home, timeoutMs: seconds(a) * 1000, signal: tc?.signal, onOutput: stream.push });
      } finally {
        stream.flush();
      }
      const text = describe({ program: "x", args: [] }, out, ctx.guard.root, seconds(a)).replace(/^\$ x\n/, `${ps ? "PS>" : "$"} ${a.command.length > 500 ? `${a.command.slice(0, 500)} …` : a.command}\n`);
      const ok = out.code === 0 && !out.ended;
      const removing = ok ? [] : ps ? psRemovingParts(a.command) : removingParts(a.command);
      return {
        ok,
        text,
        // It failed, and part of it deletes or moves things that may already be gone: no more guesses.
        stopTask: removing.length
          ? `The command failed, and it deletes or moves things (${removing.join("; ")}), which may already have happened. I stopped here instead of trying again. ` +
            "Check what is there now, then tell me how to go on."
          : undefined,
        command: { command: a.command.length > 300 ? `${a.command.slice(0, 300)} …` : a.command, exitCode: out.code, ended: out.ended, tail: redactSecrets(out.tail).text.slice(-1_500) },
      };
    },
  }) as AgentTool;
}

// ---------- paths that aren't there, and lines that remove things ----------

const LEADING = new Set(["sudo", "env", "nice", "nohup", "time", "ionice", "stdbuf", "command"]);
/** Programs whose arguments, but the last, are sources that must exist. */
const COPIERS = new Set(["cp", "mv", "rsync", "install"]);
/** Programs that delete or move things away. */
const REMOVERS = new Set(["rm", "rmdir", "unlink", "shred", "mv"]);
/** Earlier parts like these can't make a missing source. */
const CANT_MAKE = new Set(["rm", "rmdir", "unlink", "shred", "cd", "ls", "echo", "true", "test", "[", "stat", "cat", "printf", "pwd"]);

export type Missing = { program: string; path: string; mayBeMade: boolean };

/** Options that take the next word as their value (so it isn't a path to copy). */
const VALUE_OPTIONS: Record<string, Set<string>> = {
  cp: new Set(["-S", "--suffix"]),
  mv: new Set(["-S", "--suffix"]),
  install: new Set(["-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix"]),
  rsync: new Set(["-e", "--rsh", "-f", "--filter", "-T", "--temp-dir", "-B", "--block-size", "--exclude", "--include", "--exclude-from", "--include-from",
    "--files-from", "--log-file", "--password-file", "--chmod", "--chown", "--partial-dir", "--compare-dest", "--copy-dest", "--link-dest", "--backup-dir",
    "--suffix", "--rsync-path", "--port", "--timeout", "--bwlimit", "--max-size", "--min-size", "--usermap", "--groupmap", "--out-format"]),
};

/** A copy's operands (paths, in order) and whether -t named the destination, which is then left out. */
function operands(name: string, args: string[]): { plain: string[]; toDir: boolean } {
  const takes = VALUE_OPTIONS[name] ?? new Set<string>();
  const plain: string[] = [];
  let toDir = false;
  let ended = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!ended && a === "--") ended = true;
    else if (!ended && (a === "-t" || a === "--target-directory")) {
      toDir = true;
      i++;
    } else if (!ended && a.startsWith("--target-directory=")) toDir = true;
    else if (!ended && a.startsWith("-") && a !== "-") {
      if (takes.has(a)) i++;
    } else plain.push(a);
  }
  return { plain, toDir };
}

function program(words: string[]): { name: string; args: string[] } | null {
  let i = 0;
  while (i < words.length && (LEADING.has(words[i]!) || (i > 0 && LEADING.has(words[0]!) && words[i]!.startsWith("-")))) i++;
  return i < words.length ? { name: path.basename(words[i]!), args: words.slice(i + 1) } : null;
}

/** The sources a copy or move reads that don't exist, and whether an earlier part of the line could make them. */
export function missingSources(line: string, cwd: string, home: string): Missing[] {
  const parsed = parseShell(line);
  if (!parsed.ok) return [];
  const out: Missing[] = [];
  let here = cwd;
  let maker = false;
  const resolve = (p: string) => path.resolve(here, p === "~" ? home : p.startsWith("~/") ? path.join(home, p.slice(2)) : p);
  for (const c of parsed.commands) {
    const p = program(c.words);
    if (!p) continue;
    if (p.name === "cd" && p.args[0] && !c.vars) here = resolve(p.args[0]);
    if (COPIERS.has(p.name) && !c.vars) {
      const { plain, toDir } = operands(p.name, p.args);
      const sources = (toDir ? plain : plain.slice(0, -1)).filter((a) => !/[*?[{]/.test(a) && !/^[^/]*:/.test(a));
      for (const s of sources) {
        const abs = resolve(s);
        if (!fsSync.existsSync(abs)) out.push({ program: p.name, path: abs, mayBeMade: maker });
      }
    }
    if (!CANT_MAKE.has(p.name)) maker = true;
  }
  return out;
}

/** The parts of a line that delete or move things away. */
export function removingParts(line: string): string[] {
  const parsed = parseShell(line);
  if (!parsed.ok) return [];
  return parsed.commands
    .filter((c) => {
      const p = program(c.words);
      return !!p && REMOVERS.has(p.name);
    })
    .map((c) => c.words.join(" ").slice(0, 200));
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

export type FoundShell = { path: string; kind: ShellKind; reason?: undefined } | { path: null; reason: string };

/**
 * The shell on this server, or null with the reason: bash, or Windows PowerShell on Windows.
 * setting: "auto", "off", "bash" (Git's bash on Windows, for development), or a full path.
 */
export async function findShell(setting: string): Promise<FoundShell> {
  if (setting === "off") return { path: null, reason: "turned off (OUTPOST_SHELL=off)" };
  const exists = (p: string) => fs.stat(p).then((s) => s.isFile(), () => false);
  if (setting !== "auto" && setting !== "bash") return (await exists(setting)) ? { path: setting, kind: /(powershell|pwsh)(\.exe)?$/i.test(setting) ? "powershell" : "bash" } : { path: null, reason: `${setting} (OUTPOST_SHELL) was not found` };
  if (process.platform !== "win32") {
    for (const p of ["/bin/bash", "/usr/bin/bash"]) if (await exists(p)) return { path: p, kind: "bash" };
    return { path: null, reason: "bash was not found on this server" };
  }
  if (setting === "auto") {
    // Part of every Windows since 10 / Server 2016.
    const p = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    return (await exists(p)) ? { path: p, kind: "powershell" } : { path: null, reason: "Windows PowerShell was not found" };
  }
  // Windows (development): Git's bash. Not System32\bash.exe, which starts WSL.
  const candidates = [
    "C:\\Program Files\\Git\\bin\\bash.exe",
    ...(process.env.PATH ?? "").split(";").filter((d) => d && !/system32/i.test(d)).map((d) => `${d.replace(/\\$/, "")}\\bash.exe`),
  ];
  for (const p of candidates) if (await exists(p)) return { path: p, kind: "bash" };
  return { path: null, reason: "bash was not found (install Git for Windows, or set OUTPOST_SHELL)" };
}
