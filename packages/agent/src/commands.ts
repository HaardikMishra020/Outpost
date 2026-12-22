/**
 * Risk rules for commands: fixed in code, never the AI's judgement.
 *
 * A command is one program and its arguments, run without a shell: there are
 * no pipes, `&&`, `;`, `$(...)` or redirections to hide a second command in.
 * Steps that need them are run one by one. Every call is then judged:
 *
 * - blocked: never runs, in any mode (privileges, the sandbox itself,
 *   protected files, paths that leave the workspace);
 * - safe: only looks (versions, listings, git status, reading files);
 * - normal: does ordinary work in the workspace (run a script or tests, make
 *   a venv, install packages into it, make folders and files). Its file
 *   changes are snapshotted, so it can be undone;
 * - risky: everything else, including any program not on these lists,
 *   deleting, inline code (`python -c`, `sh`), and the network tools.
 *
 * The sandbox still applies to every one of them.
 */
import { isProtectedName } from "./guard.js";
import type { Risk } from "./permissions.js";

export type CommandCall = { program: string; args: string[] };
export type CommandVerdict = { risk: Risk; reason: string } | { blocked: string };

/** Privileges, other machines' or the system's control, and ways out of the sandbox. */
const BLOCKED = new Set([
  "sudo", "su", "doas", "pkexec", "runuser", "setpriv", "capsh",
  "chroot", "nsenter", "unshare", "bwrap", "firejail", "mount", "umount", "pivot_root",
  "docker", "podman", "kubectl", "lxc", "machinectl", "systemd-run",
  "systemctl", "service", "shutdown", "reboot", "halt", "poweroff", "init", "telinit",
  "crontab", "at", "passwd", "chpasswd", "useradd", "usermod", "userdel", "groupadd",
  "iptables", "nft", "ip", "ifconfig", "route", "sysctl", "modprobe", "insmod", "setcap",
  "apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "apk", "pacman", "snap", "brew", "choco", "winget",
  "reg", "regedit", "powershell", "pwsh", "cmd", "wsl", "runas", "schtasks", "sc", "netsh",
]);

/** Programs that only read or report. */
export const SAFE = new Set(["ls", "dir", "cat", "head", "tail", "wc", "pwd", "echo", "which", "whoami", "uname", "date", "grep", "tree", "du", "df", "file", "stat", "sort", "uniq", "diff", "cmp", "realpath", "basename", "dirname", "true", "false"]);

/** Ordinary work in the workspace. */
export const NORMAL = new Set(["mkdir", "touch", "cp", "mv", "pytest", "black", "ruff", "flake8", "mypy", "pylint", "tsc", "eslint", "prettier"]);

/** Interpreters: normal when they run a file or a module, risky with inline code. */
export const INTERPRETERS = new Set(["python", "python3", "py", "node", "deno", "bun", "ruby", "perl", "php"]);
const INLINE_FLAGS = new Set(["-c", "-e", "--eval", "-p", "--print", "-r", "-E"]);

export const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "env", "xargs", "nohup", "timeout", "nice", "time", "watch", "script", "expect", "eval", "exec", "source"]);
export const DELETERS = new Set(["rm", "rmdir", "del", "erase", "rd", "shred", "unlink", "truncate", "dd", "wipe", "srm"]);
export const NETWORK = new Set(["curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "git-remote-http"]);

/** Git subcommands that only read. */
const GIT_READ = new Set(["status", "log", "diff", "show", "branch", "rev-parse", "ls-files", "blame", "describe", "shortlog", "tag"]);
const PIP_READ = new Set(["--version", "-V", "list", "show", "freeze", "check", "help", "--help"]);
const NPM_NORMAL = new Set(["install", "i", "ci", "test", "t", "run", "run-script", "init", "--version", "-v", "ls", "list", "outdated"]);

/** What the program is called, without folders or a Windows extension (".venv/bin/python3.12" -> "python3"). */
export function programName(program: string): string {
  const base = program.split(/[\\/]/).pop()!.toLowerCase().replace(/\.(exe|cmd|bat|com)$/, "");
  const m = /^(python|pip)(3)?(\.\d+)?$/.exec(base);
  return m ? `${m[1]}${m[2] ?? ""}` : base;
}

/** How the command is shown to people and in the audit log. */
export function commandLine(c: CommandCall): string {
  return [c.program, ...c.args].map((a) => (/^[\w./:=@%+,-]+$/.test(a) ? a : JSON.stringify(a))).join(" ");
}

/** A path-looking argument that leaves the workspace or names a protected file. Null when fine. */
function pathProblem(arg: string): string | null {
  // "--out=../x" style values are checked too.
  const value = arg.startsWith("-") && arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg;
  const parts = value.split(/[\\/]/);
  if (parts.some((p) => isProtectedName(p))) return `it names a protected file or folder (${value})`;
  if (parts.includes("..")) return `it reaches outside the workspace (${value})`;
  if (/^(\/|[a-z]:[\\/]|\\\\|~)/i.test(value)) return `it uses a path outside the workspace (${value})`;
  return null;
}

export function classifyCommand(c: CommandCall): CommandVerdict {
  const name = programName(c.program);
  if (!name) return { blocked: "no program was given" };
  if (BLOCKED.has(name)) return { blocked: `${name} is never allowed: it would need privileges or leave the sandbox` };
  const programPath = /[\\/]/.test(c.program) ? pathProblem(c.program) : null;
  if (programPath) return { blocked: `the program path is not allowed: ${programPath}` };
  for (const a of c.args) {
    const p = pathProblem(a);
    if (p) return { blocked: `an argument is not allowed: ${p}` };
  }
  return classifyProgram(c);
}

/** The rules for project work, without the path and privilege checks (the shell tool does its own). */
export function classifyProgram(c: CommandCall): { risk: Risk; reason: string } {
  const name = programName(c.program);
  const [first = "", second = ""] = c.args;

  if (SHELLS.has(name)) return { risk: "risky", reason: `${name} can run any other command` };
  if (DELETERS.has(name)) return { risk: "risky", reason: "it deletes or overwrites files" };
  if (NETWORK.has(name)) return { risk: "risky", reason: "it uses the network" };
  if (SAFE.has(name)) return { risk: "safe", reason: "it only reads" };
  if (NORMAL.has(name)) return { risk: "normal", reason: "ordinary work in the workspace" };

  if (name === "find") {
    return c.args.some((a) => /^-(exec|execdir|ok|okdir|delete|fprint|fprintf|fls)$/.test(a))
      ? { risk: "risky", reason: "find with -exec or -delete can run commands or delete" }
      : { risk: "safe", reason: "it only reads" };
  }
  if (name === "git") {
    if (GIT_READ.has(first) && !c.args.some((a) => /^(-D|-d|--delete|-f|--force|-m|-M|--move|-c|--output)/.test(a) || a.startsWith("--ext-diff"))) {
      return { risk: "safe", reason: "it only reads the repository" };
    }
    return { risk: "risky", reason: `git ${first || ""} changes the repository or uses the network`.replace("  ", " ") };
  }
  if (name === "pip" || name === "pip3") return pip(c.args);
  if (INTERPRETERS.has(name)) {
    if (!first || c.args.some((a) => INLINE_FLAGS.has(a))) return { risk: "risky", reason: `${name} with inline code (or none) can do anything` };
    if (first === "--version" || first === "-V") return { risk: "safe", reason: "it only reports the version" };
    if (first === "-m") {
      if (second === "pip") return pip(c.args.slice(2));
      if (second === "venv" || second === "pytest" || second === "unittest" || second === "py_compile" || second === "compileall") {
        return { risk: "normal", reason: `python -m ${second} works in the workspace` };
      }
      if (second === "http.server") return { risk: "risky", reason: "it keeps running (start_process comes later)" };
      return { risk: "normal", reason: `runs the module ${second}` };
    }
    if (first.startsWith("-")) return { risk: "risky", reason: `${name} with ${first} is not on the list` };
    return { risk: "normal", reason: `runs ${first}` };
  }
  if (name === "npm" || name === "pnpm" || name === "yarn") {
    if (NPM_NORMAL.has(first)) return { risk: "normal", reason: `${name} ${first} works in the workspace` };
    return { risk: "risky", reason: `${name} ${first} is not on the list` };
  }
  return { risk: "risky", reason: `${name} is not on Outpost's list of known commands` };
}

function pip(args: string[]): { risk: Risk; reason: string } {
  const [sub = ""] = args;
  if (PIP_READ.has(sub)) return { risk: "safe", reason: "it only reports packages" };
  if (sub === "install") {
    // Only plain package names and requirement files: no URLs, no index or build options.
    if (args.some((a) => /:\/\//.test(a) || /^--(index-url|extra-index-url|trusted-host|find-links|no-binary|editable|global-option|config-settings|target|prefix|root|user)/.test(a) || a === "-e" || a === "-f" || a === "-i")) {
      return { risk: "risky", reason: "pip install with a URL or that option is not on the list" };
    }
    return { risk: "normal", reason: "installs packages into the workspace's environment" };
  }
  return { risk: "risky", reason: `pip ${sub} is not on the list` };
}
