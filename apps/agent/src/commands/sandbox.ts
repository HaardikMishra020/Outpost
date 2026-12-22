/**
 * Runs one command in a workspace, in a sandbox.
 *
 * bubblewrap (Linux): a fresh set of namespaces per command, as this
 * unprivileged user. The system is read-only, home folders and the rest of
 * the machine are not there, /tmp is empty, the workspace is the only thing
 * that can be written, and its protected files are hidden (.git is
 * read-only). There is no network, unless the workspace allows some sites:
 * then the only way out is the agent's gate (net-gate.ts). The environment
 * is empty apart from a few plain settings: no AI key, no credentials.
 * Limits on processes and file size (prlimit), time and output; memory is
 * capped for the agent and everything it runs by its service (MemoryMax).
 *
 * "none" runs the command directly, without any of that. Only when an admin
 * sets OUTPOST_COMMAND_SANDBOX=none, for development on a laptop.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { isProtectedName } from "@outpost/agent";
import { openGate, type GateReport } from "./net-gate.js";

/**
 * The sandbox's first process when the workspace allows some sites: it offers the
 * agent's gate (a Unix socket bound in) as an HTTP proxy on the sandbox's own
 * 127.0.0.1, then runs the command and passes on its exit code. Node built-ins
 * only. Written next to the gate's socket for each run.
 *   node init.mjs <gate socket> <port> <program> [args...]
 */
const SANDBOX_INIT = `import { spawn } from "node:child_process";
import net from "node:net";
const [gate, port, program, ...args] = process.argv.slice(2);
const server = net.createServer((client) => {
  const up = net.connect(gate);
  client.on("error", () => up.destroy());
  up.on("error", () => client.destroy());
  client.pipe(up).pipe(client);
});
server.listen(Number(port), "127.0.0.1", () => {
  const child = spawn(program, args, { stdio: "inherit" });
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => child.kill(sig));
  child.on("error", (err) => {
    process.stderr.write(program + ": " + (err.code === "ENOENT" ? "command not found" : err.message) + "\\n");
    process.exit(127);
  });
  child.on("exit", (code, signal) => process.exit(code ?? (signal === "SIGKILL" ? 137 : 143)));
});
`;

export type SandboxKind = "bwrap" | "none" | "off";

export type RunSpec = {
  /** The workspace's real path. */
  root: string;
  /** Folder to run in, inside the workspace (relative). */
  cwd: string;
  program: string;
  args: string[];
  timeoutMs: number;
  /** Sites the command may reach over HTTPS; empty: no network. */
  hosts: string[];
  signal?: AbortSignal;
  /** Output as it comes (stdout and stderr together). */
  onOutput?(text: string): void;
};

export type RunOutcome = {
  code: number | null;
  /** Why it ended early: the time limit, Stop, or the output limit. */
  ended?: "timeout" | "stopped" | "too-much-output";
  /** The start and the end of the output (the middle is dropped past the limits). */
  head: string;
  tail: string;
  bytes: number;
  /** Characters of output, for putting head and tail together. */
  chars: number;
  ms: number;
  network: GateReport | null;
};

export const LIMITS = {
  /** Kept for the AI: this much from the start and from the end. */
  headBytes: 4_000,
  tailBytes: 8_000,
  /** A command writing more than this is stopped. */
  maxOutputBytes: 64 * 1024 * 1024,
  /** Processes for this user while a command runs (a fork bomb stops here). Memory is capped by the service (MemoryMax). */
  processes: 1024,
  fileBytes: 1024 ** 3,
  /** Workspace entries looked through for protected names to hide. */
  scanEntries: 20_000,
};

/** Folders that are never searched for protected files (big, and not the person's own files). */
const SKIP_SCAN = new Set([".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"]);

const which = (name: string) =>
  new Promise<string | null>((resolve) => {
    execFile(process.platform === "win32" ? "where" : "which", [name], (err, out) => resolve(err ? null : out.split(/\r?\n/)[0]!.trim() || null));
  });

export class Sandbox {
  private constructor(
    readonly kind: SandboxKind,
    /** When off: why. */
    readonly reason: string | null,
    private readonly bwrap: string | null,
    private readonly prlimit: string | null,
  ) {}

  /** setting: "auto" (bubblewrap on Linux when installed, else off), "bwrap", "none" or "off". */
  static async detect(setting: "auto" | SandboxKind): Promise<Sandbox> {
    if (setting === "off") return new Sandbox("off", "commands are turned off (OUTPOST_COMMAND_SANDBOX=off)", null, null);
    if (setting === "none") return new Sandbox("none", null, null, null);
    if (process.platform !== "linux") {
      const why = "the command sandbox (bubblewrap) needs Linux";
      if (setting === "bwrap") throw new Error(`OUTPOST_COMMAND_SANDBOX=bwrap: ${why}.`);
      return new Sandbox("off", `${why}; for development only, OUTPOST_COMMAND_SANDBOX=none runs commands without one`, null, null);
    }
    const bwrap = await which("bwrap");
    if (!bwrap) {
      const why = "bubblewrap is not installed (apt install bubblewrap)";
      if (setting === "bwrap") throw new Error(`OUTPOST_COMMAND_SANDBOX=bwrap: ${why}.`);
      return new Sandbox("off", why, null, null);
    }
    // It must actually work here (user namespaces can be turned off by the system).
    const works = await new Promise<string | null>((resolve) =>
      execFile(bwrap, ["--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "true"], (err, _o, e) =>
        resolve(err ? (e || err.message).trim().slice(0, 300) : null),
      ),
    );
    if (works) {
      const why = `bubblewrap can't make a sandbox here (${works})`;
      if (setting === "bwrap") throw new Error(`OUTPOST_COMMAND_SANDBOX=bwrap: ${why}.`);
      return new Sandbox("off", why, null, null);
    }
    return new Sandbox("bwrap", null, bwrap, await which("prlimit"));
  }

  get available() {
    return this.kind !== "off";
  }

  async run(spec: RunSpec): Promise<RunOutcome> {
    if (this.kind === "off") throw new Error(this.reason ?? "commands are off");
    const started = Date.now();
    const gate = spec.hosts.length && this.kind === "bwrap" ? await openGate(spec.hosts) : null;
    try {
      const child = this.kind === "bwrap" ? await this.spawnBwrap(spec, gate ? { socket: gate.socket, dir: gate.dir } : null) : this.spawnDirect(spec);
      return await collect(child, spec, started, gate?.report ?? null, this.kind);
    } finally {
      gate?.close();
    }
  }

  private async spawnBwrap(spec: RunSpec, gate: { socket: string; dir: string } | null): Promise<ChildProcess> {
    const ws = spec.root;
    const cwd = path.join(ws, spec.cwd);
    const a: string[] = [
      "--unshare-all",
      "--die-with-parent",
      "--new-session",
      "--clearenv",
      "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
      "--setenv", "HOME", "/tmp/home",
      "--setenv", "LANG", "C.UTF-8",
      "--setenv", "PYTHONUNBUFFERED", "1",
      "--setenv", "PIP_DISABLE_PIP_VERSION_CHECK", "1",
      "--setenv", "PIP_NO_INPUT", "1",
      "--ro-bind", "/usr", "/usr",
      "--symlink", "usr/bin", "/bin",
      "--symlink", "usr/sbin", "/sbin",
      "--symlink", "usr/lib", "/lib",
      "--symlink", "usr/lib64", "/lib64",
      "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
      "--ro-bind-try", "/etc/ssl", "/etc/ssl",
      "--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates",
      "--ro-bind-try", "/etc/pki", "/etc/pki",
      "--ro-bind-try", "/etc/localtime", "/etc/localtime",
      "--proc", "/proc",
      "--dev", "/dev",
      "--tmpfs", "/tmp",
      "--dir", "/tmp/home",
      "--bind", ws, ws,
    ];
    // Hide protected files and folders inside the workspace; .git stays readable but can't be changed.
    for (const p of await protectedPaths(ws)) {
      if (path.basename(p).toLowerCase() === ".git") a.push("--ro-bind", p, p);
      else if (p.endsWith(path.sep)) a.push("--tmpfs", p.slice(0, -1));
      else a.push("--ro-bind", "/dev/null", p);
    }

    const run: string[] = [];
    if (this.prlimit) run.push(this.prlimit, `--nproc=${LIMITS.processes}`, `--fsize=${LIMITS.fileBytes}`, "--");
    if (gate) {
      const node = process.execPath;
      const init = path.join(gate.dir, "init.mjs");
      await fs.writeFile(init, SANDBOX_INIT, { mode: 0o600 });
      a.push("--ro-bind", gate.socket, "/run/outpost/gate.sock", "--ro-bind", init, "/run/outpost/init.mjs");
      if (!node.startsWith("/usr/")) a.push("--ro-bind", node, "/run/outpost/node");
      const proxy = "http://127.0.0.1:3128";
      a.push("--setenv", "HTTPS_PROXY", proxy, "--setenv", "https_proxy", proxy, "--setenv", "HTTP_PROXY", proxy, "--setenv", "http_proxy", proxy, "--setenv", "NO_PROXY", "");
      run.push(node.startsWith("/usr/") ? node : "/run/outpost/node", "/run/outpost/init.mjs", "/run/outpost/gate.sock", "3128");
    }
    run.push(spec.program, ...spec.args);
    // Last: everything not bound read-write (the workspace, /tmp) is read-only, the sandbox's own root included.
    a.push("--remount-ro", "/", "--chdir", cwd);
    return spawn(this.bwrap!, [...a, ...run], { stdio: ["ignore", "pipe", "pipe"], detached: true, env: {} });
  }

  /** No sandbox (development only): the workspace folder, and a short, clean environment. */
  private spawnDirect(spec: RunSpec): ChildProcess {
    const keep = ["PATH", "PATHEXT", "SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "LANG", "HOME", "USERPROFILE"];
    const env: NodeJS.ProcessEnv = { PYTHONUNBUFFERED: "1", PIP_DISABLE_PIP_VERSION_CHECK: "1", PIP_NO_INPUT: "1" };
    for (const k of keep) if (process.env[k]) env[k] = process.env[k];
    return spawn(spec.program, spec.args, {
      cwd: path.join(spec.root, spec.cwd),
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      detached: process.platform !== "win32",
    });
  }
}

/** Protected names in the workspace (folders end with a separator), up to the scan limit. */
async function protectedPaths(root: string): Promise<string[]> {
  const found: string[] = [];
  const queue = [root];
  let seen = 0;
  while (queue.length && seen < LIMITS.scanEntries) {
    const dir = queue.shift()!;
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      seen++;
      const p = path.join(dir, e.name);
      if (isProtectedName(e.name)) {
        if (e.isDirectory()) found.push(p + path.sep);
        else if (e.isFile()) found.push(p);
        continue;
      }
      if (e.isDirectory() && !SKIP_SCAN.has(e.name)) queue.push(p);
    }
  }
  return found;
}

function kill(child: ChildProcess, kind: SandboxKind) {
  if (child.pid === undefined || child.exitCode !== null) return;
  if (process.platform === "win32") {
    execFile("taskkill", ["/pid", String(child.pid), "/T", "/F"], () => undefined);
    return;
  }
  try {
    // The whole process group; with bubblewrap, ending it ends everything in the sandbox.
    process.kill(-child.pid, "SIGKILL");
  } catch {
    child.kill("SIGKILL");
  }
  void kind;
}

function collect(child: ChildProcess, spec: RunSpec, started: number, network: GateReport | null, kind: SandboxKind): Promise<RunOutcome> {
  return new Promise((resolve) => {
    let head = "";
    let tail = "";
    let bytes = 0;
    let chars = 0;
    let ended: RunOutcome["ended"];
    const take = (chunk: Buffer) => {
      bytes += chunk.length;
      const text = chunk.toString("utf8");
      chars += text.length;
      if (head.length < LIMITS.headBytes) head += text.slice(0, LIMITS.headBytes - head.length);
      tail = (tail + text).slice(-LIMITS.tailBytes);
      spec.onOutput?.(text);
      if (bytes > LIMITS.maxOutputBytes && !ended) {
        ended = "too-much-output";
        kill(child, kind);
      }
    };
    child.stdout!.on("data", take);
    child.stderr!.on("data", take);
    const timer = setTimeout(() => {
      ended ??= "timeout";
      kill(child, kind);
    }, spec.timeoutMs);
    const onAbort = () => {
      ended ??= "stopped";
      kill(child, kind);
    };
    spec.signal?.addEventListener("abort", onAbort, { once: true });
    if (spec.signal?.aborted) onAbort();
    let spawnError: string | null = null;
    child.on("error", (err) => {
      spawnError = (err as NodeJS.ErrnoException).code === "ENOENT" ? `${spec.program}: command not found\n` : `${err.message}\n`;
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      spec.signal?.removeEventListener("abort", onAbort);
      if (spawnError) {
        head ||= spawnError;
        tail = spawnError;
        bytes ||= spawnError.length;
        chars ||= spawnError.length;
      }
      resolve({ code: spawnError ? 127 : code, ended, head, tail, bytes, chars, ms: Date.now() - started, network });
    });
  });
}
