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
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { isProtectedName } from "@outpost/agent";
import { openGate, type GateReport } from "./net-gate.js";

/**
 * The sandbox's first process when it needs one: it offers the agent's gate
 * (a Unix socket bound in) as an HTTP proxy on the sandbox's own 127.0.0.1,
 * and, for programs that keep running, a check socket through which the
 * agent reaches ports inside the sandbox (http_check): each connection
 * starts with "<port>\n" and is then relayed to 127.0.0.1:<port>. Then it
 * runs the command and passes on its exit code. Node built-ins only.
 *   node init.mjs <gate socket|-> <proxy port> <check socket|-> <program> [args...]
 */
const SANDBOX_INIT = `import { spawn } from "node:child_process";
import net from "node:net";
const [gate, port, check, program, ...args] = process.argv.slice(2);
const listening = [];
if (gate !== "-") {
  const proxy = net.createServer((client) => {
    const up = net.connect(gate);
    client.on("error", () => up.destroy());
    up.on("error", () => client.destroy());
    client.pipe(up).pipe(client);
  });
  listening.push(new Promise((r) => proxy.listen(Number(port), "127.0.0.1", r)));
}
if (check !== "-") {
  const relay = net.createServer((client) => {
    let head = Buffer.alloc(0);
    client.on("error", () => client.destroy());
    const onData = (d) => {
      head = Buffer.concat([head, d]);
      const nl = head.indexOf(10);
      if (nl < 0) return head.length > 16 ? client.destroy() : undefined;
      client.off("data", onData);
      const to = Number(head.subarray(0, nl).toString());
      if (!Number.isInteger(to) || to < 1 || to > 65535) return client.destroy();
      const up = net.connect(to, "127.0.0.1");
      up.on("error", () => client.destroy());
      up.write(head.subarray(nl + 1));
      client.pipe(up).pipe(client);
    };
    client.on("data", onData);
  });
  listening.push(new Promise((r) => relay.listen(check, r)));
}
Promise.all(listening).then(() => {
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
      const child = this.kind === "bwrap" ? await this.spawnBwrap(spec, gate ? { socket: gate.socket, dir: gate.dir } : null, null) : this.spawnDirect(spec);
      return await collect(child, spec, started, gate?.report ?? null, this.kind);
    } finally {
      gate?.close();
    }
  }

  /**
   * Start a program that keeps running (a web app): same sandbox as run(), no
   * time limit of its own; whoever starts it stops it. With bubblewrap it has
   * its own network, reached for checks through a socket (see SANDBOX_INIT).
   */
  async start(spec: Omit<RunSpec, "timeoutMs" | "signal" | "onOutput">): Promise<ProcessHandle> {
    if (this.kind === "off") throw new Error(this.reason ?? "commands are off");
    const gate = spec.hosts.length && this.kind === "bwrap" ? await openGate(spec.hosts) : null;
    let checkDir: string | null = null;
    try {
      let child: ChildProcess;
      if (this.kind === "bwrap") {
        checkDir = await fs.mkdtemp(path.join(os.tmpdir(), "outpost-proc-"));
        await fs.chmod(checkDir, 0o700);
        child = await this.spawnBwrap(spec, gate ? { socket: gate.socket, dir: gate.dir } : null, checkDir);
      } else {
        child = this.spawnDirect(spec);
      }
      const dir = checkDir;
      const handle = new ProcessHandle(child, this.kind, dir ? path.join(dir, "check.sock") : null, () => {
        gate?.close();
        if (dir) void fs.rm(dir, { recursive: true, force: true });
      });
      return handle;
    } catch (err) {
      gate?.close();
      if (checkDir) await fs.rm(checkDir, { recursive: true, force: true });
      throw err;
    }
  }

  private async spawnBwrap(spec: Pick<RunSpec, "root" | "cwd" | "program" | "args">, gate: { socket: string; dir: string } | null, checkDir: string | null): Promise<ChildProcess> {
    const ws = spec.root;
    const cwd = path.join(ws, spec.cwd);
    const a: string[] = [
      "--unshare-all",
      // The agent runs as root on a server (broad access): commands in the sandbox keep no capabilities.
      ...(process.getuid?.() === 0 ? ["--cap-drop", "ALL"] : []),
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
    if (gate || checkDir) {
      const node = process.execPath;
      const init = path.join((gate?.dir ?? checkDir)!, "init.mjs");
      await fs.writeFile(init, SANDBOX_INIT, { mode: 0o600 });
      a.push("--ro-bind", init, "/run/outpost/init.mjs");
      if (!node.startsWith("/usr/")) a.push("--ro-bind", node, "/run/outpost/node");
      if (gate) {
        a.push("--ro-bind", gate.socket, "/run/outpost/gate.sock");
        const proxy = "http://127.0.0.1:3128";
        a.push("--setenv", "HTTPS_PROXY", proxy, "--setenv", "https_proxy", proxy, "--setenv", "HTTP_PROXY", proxy, "--setenv", "http_proxy", proxy);
        // The app's own address is not sent through the proxy.
        a.push("--setenv", "NO_PROXY", "127.0.0.1,localhost", "--setenv", "no_proxy", "127.0.0.1,localhost");
      }
      // The check socket is made inside the sandbox, in a folder of the agent's that is bound in.
      if (checkDir) a.push("--bind", checkDir, "/run/outpost/proc");
      run.push(
        node.startsWith("/usr/") ? node : "/run/outpost/node",
        "/run/outpost/init.mjs",
        gate ? "/run/outpost/gate.sock" : "-",
        "3128",
        checkDir ? "/run/outpost/proc/check.sock" : "-",
      );
    }
    run.push(spec.program, ...spec.args);
    // Last: everything not bound read-write (the workspace, /tmp) is read-only, the sandbox's own root included.
    a.push("--remount-ro", "/", "--chdir", cwd);
    return spawn(this.bwrap!, [...a, ...run], { stdio: ["ignore", "pipe", "pipe"], detached: true, env: {} });
  }

  /** No sandbox (development only): the workspace folder, and a short, clean environment. */
  private spawnDirect(spec: Pick<RunSpec, "root" | "cwd" | "program" | "args">): ChildProcess {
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

export type ShellKind = "bash" | "powershell";

export type HostRunSpec = {
  /** The shell (bash or powershell.exe) that runs the line. */
  shell: string;
  kind?: ShellKind;
  line: string;
  /** Absolute folder to start in. */
  cwd: string;
  home: string;
  timeoutMs: number;
  signal?: AbortSignal;
  onOutput?(text: string): void;
};

/**
 * Run a checked command line on the server itself, outside any sandbox (the
 * shell tool): its own process group, no input, and a short environment that
 * holds none of Outpost's settings (the AI key never reaches a command).
 */
export function runOnHost(spec: HostRunSpec): Promise<RunOutcome> {
  const env: NodeJS.ProcessEnv = {
    PATH: process.platform === "win32" ? process.env.PATH : `${process.platform === "darwin" ? "/opt/homebrew/bin:/opt/homebrew/sbin:" : ""}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
    HOME: spec.home,
    LANG: "C.UTF-8",
    TERM: "dumb",
    PAGER: "cat",
    GIT_PAGER: "cat",
    SYSTEMD_PAGER: "",
    SYSTEMD_COLORS: "0",
    DEBIAN_FRONTEND: "noninteractive",
    NEEDRESTART_MODE: "a",
    PYTHONUNBUFFERED: "1",
    PIP_DISABLE_PIP_VERSION_CHECK: "1",
  };
  if (process.platform === "win32") for (const k of WINDOWS_ENV) if (process.env[k]) env[k] = process.env[k];
  const started = Date.now();
  const child = spawn(spec.shell, spec.kind === "powershell" ? powershellArgs(spec.line) : ["-c", spec.line], {
    cwd: spec.cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    detached: process.platform !== "win32",
  });
  return collect(child, { root: spec.cwd, cwd: ".", program: path.basename(spec.shell), args: [], timeoutMs: spec.timeoutMs, hosts: [], signal: spec.signal, onOutput: spec.onOutput }, started, null, "none");
}

/** What Windows and its programs need to find their own places. None of it is secret, or Outpost's. */
const WINDOWS_ENV = ["SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "PATHEXT", "ComSpec", "OS", "COMPUTERNAME", "USERNAME", "USERDOMAIN", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "ALLUSERSPROFILE",
  "PUBLIC", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"];

/** Longer lines don't fit in one Windows command line once encoded. */
export const POWERSHELL_MAX = 10_000;

/**
 * Run one line with Windows PowerShell. It is passed encoded, so no quoting on the way can change
 * it. It stops at the first cmdlet that fails, as a person reading the card would expect, and ends
 * with the last program's exit code. PATH is read again, so a program just installed is found.
 */
export function powershellArgs(line: string): string[] {
  const script = [
    "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $OutputEncoding=[Console]::OutputEncoding",
    "$env:Path=[Environment]::GetEnvironmentVariable('Path','Machine')+';'+$env:Path; $global:LASTEXITCODE=0",
    line,
    "if ($LASTEXITCODE) { exit $LASTEXITCODE }",
  ].join("\n");
  return ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-Command",
    // Not -EncodedCommand: with it, errors come out as XML.
    `& ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${Buffer.from(script, "utf16le").toString("base64")}'))))`];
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

/** Output kept for a program that keeps running: the newest this many characters. */
export const PROCESS_BUFFER = 64 * 1024;

/** A program that keeps running: its output in a capped buffer, read piece by piece. */
export class ProcessHandle {
  private buf = "";
  /** Characters written in all, and how many of them were read already. */
  private written = 0;
  private read = 0;
  private waiters: (() => void)[] = [];
  readonly started = Date.now();
  code: number | null = null;
  ended: "exited" | "stopped" | null = null;
  readonly closed: Promise<void>;

  constructor(
    private readonly child: ChildProcess,
    private readonly kind: SandboxKind,
    /** With bubblewrap: the socket that reaches the sandbox's own 127.0.0.1. */
    readonly checkSocket: string | null,
    cleanup: () => void,
  ) {
    const take = (d: Buffer) => {
      const text = d.toString("utf8");
      this.written += text.length;
      this.buf = (this.buf + text).slice(-PROCESS_BUFFER);
      this.wake();
    };
    child.stdout!.on("data", take);
    child.stderr!.on("data", take);
    this.closed = new Promise((resolve) => {
      let spawnError = "";
      child.on("error", (err) => {
        spawnError = (err as NodeJS.ErrnoException).code === "ENOENT" ? "command not found\n" : `${err.message}\n`;
      });
      child.on("close", (code) => {
        if (spawnError) take(Buffer.from(spawnError));
        this.code = spawnError ? 127 : code;
        this.ended ??= "exited";
        cleanup();
        this.wake();
        resolve();
      });
    });
  }

  get running() {
    return this.ended === null;
  }

  private wake() {
    for (const w of this.waiters.splice(0)) w();
  }

  /** Wait up to ms for new output or the end, whichever comes first. */
  async waitForOutput(ms: number) {
    if (this.written > this.read || !this.running || ms <= 0) return;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, ms);
      this.waiters.push(() => {
        clearTimeout(t);
        resolve();
      });
    });
  }

  /** Output since the last read; says how much was dropped when the buffer overflowed. */
  takeNew(): { text: string; dropped: number } {
    const fresh = this.written - this.read;
    const have = Math.min(fresh, this.buf.length);
    this.read = this.written;
    return { text: have ? this.buf.slice(-have) : "", dropped: fresh - have };
  }

  /** The newest output, read or not. */
  tail(chars: number) {
    return this.buf.slice(-chars);
  }

  async stop() {
    if (!this.running) return;
    this.ended = "stopped";
    kill(this.child, this.kind);
    await Promise.race([this.closed, new Promise((r) => setTimeout(r, 5_000))]);
  }

  /** A connection to 127.0.0.1:port as the program sees it. */
  connect(port: number): net.Socket {
    if (!this.checkSocket) return net.connect(port, "127.0.0.1");
    const s = net.connect(this.checkSocket);
    s.write(`${port}\n`);
    return s;
  }
}
