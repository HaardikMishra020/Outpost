/**
 * Programs that keep running, such as a web app: start_process,
 * read_process_output, stop_process, and http_check to see that it answers.
 * They belong to one task: at most MAX_PROCESSES at a time, and all of them
 * are stopped when the task ends (finished, stopped, or at a limit).
 *
 * http_check reaches only 127.0.0.1, as the program sees it. With bubblewrap
 * every process has its own network, so the check goes through that
 * process's check socket (sandbox.ts); without a sandbox, straight to the
 * machine's own 127.0.0.1.
 */
import http from "node:http";
import { commandLine, defineTool, redactSecrets, type AgentTool, type ToolContext } from "@outpost/agent";
import { z } from "zod";
import type { CommandContext } from "./command-tools.js";
import { locate, networkText } from "./command-tools.js";
import type { ProcessHandle } from "./sandbox.js";

export const MAX_PROCESSES = 3;
/** Characters of new output returned by one read. */
const READ_LIMIT = 8_000;
/** Characters of a page returned by http_check. */
const BODY_LIMIT = 2_000;

type Entry = { id: number; line: string; handle: ProcessHandle };

/** The processes of one task. */
export class ProcessSet {
  private readonly list: Entry[] = [];
  private next = 1;

  constructor(private readonly onEnded?: (e: { id: number; line: string; code: number | null }) => void) {}

  /** True once a process was started in this task (its changes are then looked for at every step). */
  get used() {
    return this.list.length > 0;
  }

  get running() {
    return this.list.filter((e) => e.handle.running);
  }

  add(line: string, handle: ProcessHandle): Entry {
    const e = { id: this.next++, line, handle };
    this.list.push(e);
    void handle.closed.then(() => {
      if (handle.ended === "exited") this.onEnded?.({ id: e.id, line, code: handle.code });
    });
    return e;
  }

  get(id: number | undefined): Entry | string {
    if (id === undefined) {
      const live = this.running;
      if (live.length === 1) return live[0]!;
      if (!this.list.length) return "no process was started in this task";
      if (!live.length) return `give the process number (${this.list.map((e) => e.id).join(", ")})`;
      return `several are running: give the process number (${live.map((e) => `${e.id}: ${e.line}`).join("; ")})`;
    }
    return this.list.find((e) => e.id === id) ?? `there is no process ${id} (${this.list.map((e) => e.id).join(", ") || "none started"})`;
  }

  /** At the end of the task. */
  async stopAll(): Promise<Entry[]> {
    const live = this.running;
    await Promise.all(live.map((e) => e.handle.stop()));
    return live;
  }
}

const status = (h: ProcessHandle) =>
  h.running ? `running (${Math.round((Date.now() - h.started) / 1000)} s)` : h.ended === "stopped" ? "stopped" : `exited with code ${h.code ?? "none"}`;

/** The newest output, saying how much before it was left out. */
function shown(text: string, dropped: number): string {
  const left = dropped + Math.max(0, text.length - READ_LIMIT);
  return left ? `… (${left} earlier characters left out) …\n${text.slice(-READ_LIMIT)}` : text;
}

const clean = (ctx: CommandContext, s: string) => redactSecrets(s.split(ctx.guard.root).join(".")).text;

const StartInput = z.object({
  program: z.string().min(1).max(500),
  args: z.array(z.string().max(2_000)).max(100).default([]),
  cwd: z.string().max(1_000).default("."),
});

export function processTools(ctx: CommandContext, set: ProcessSet): AgentTool[] {
  const start = defineTool({
    name: "start_process",
    description:
      "Start a program that keeps running (e.g. a web app), same rules as run_command. Returns its number and first output. " +
      `At most ${MAX_PROCESSES}; all are stopped when this task ends. Then use read_process_output and http_check.`,
    input: StartInput,
    writes: true,
    // A program left running is risky, whatever it is (the plan's rule); blocked stays blocked.
    risk: () => "risky",
    async preview(a) {
      const w = await locate(ctx, a);
      if (!w.ok) return { ok: false, reason: w.reason };
      if (set.running.length >= MAX_PROCESSES) return { ok: false, reason: `${MAX_PROCESSES} programs are already running in this task; stop one first` };
      return {
        ok: true,
        action: "Start program",
        target: commandLine(a),
        detail: [
          `Folder: ${w.cwd}`,
          `Network: ${networkText(ctx)}`,
          "It keeps running until stopped, at the latest when this task ends.",
          ctx.sandbox.kind === "none" ? "No sandbox on this server: it runs with the agent's own access." : "In the sandbox: only this workspace can be changed.",
        ].join("\n"),
        warning: ctx.sandbox.kind === "none" ? "This server runs commands without a sandbox (development setting)." : undefined,
      };
    },
    async run(a, tc?: ToolContext) {
      const w = await locate(ctx, a);
      if (!w.ok) return { ok: false, text: `Refused: ${w.reason}.` };
      if (set.running.length >= MAX_PROCESSES) return { ok: false, text: `Refused: ${MAX_PROCESSES} programs are already running; stop one first.` };
      const handle = await ctx.sandbox.start({ root: ctx.guard.root, cwd: w.cwd, program: a.program, args: a.args, hosts: ctx.hosts });
      const line = commandLine(a) + (w.cwd !== "." ? ` (in ${w.cwd})` : "");
      const e = set.add(line, handle);
      // Give it a moment: most mistakes (a typo, a missing module) show at once.
      await handle.waitForOutput(1_500);
      if (handle.running) await new Promise((r) => setTimeout(r, 500));
      const out = handle.takeNew();
      if (out.text) tc?.output?.(clean(ctx, out.text));
      return {
        ok: handle.running || handle.code === 0,
        text: [`Process ${e.id}: $ ${line}`, `Status: ${status(handle)}`, shown(clean(ctx, out.text), out.dropped) || "(no output yet)"].join("\n"),
      };
    },
  });

  const read = defineTool({
    name: "read_process_output",
    description: "New output of a started program since the last read, and whether it still runs. wait_seconds: wait for new output (max 30).",
    input: z.object({ process: z.number().int().positive().optional(), wait_seconds: z.number().min(0).max(30).default(2) }),
    writes: false,
    async run(a) {
      const e = set.get(a.process);
      if (typeof e === "string") return { ok: false, text: `Refused: ${e}.` };
      await e.handle.waitForOutput(a.wait_seconds * 1000);
      const out = e.handle.takeNew();
      const lines = [`Process ${e.id}: ${status(e.handle)}`];
      lines.push(shown(clean(ctx, out.text), out.dropped) || "(no new output)");
      return { ok: true, text: lines.join("\n") };
    },
  });

  const stop = defineTool({
    name: "stop_process",
    description: "Stop a program started with start_process.",
    input: z.object({ process: z.number().int().positive().optional() }),
    writes: false,
    async run(a) {
      const e = set.get(a.process);
      if (typeof e === "string") return { ok: false, text: `Refused: ${e}.` };
      const was = status(e.handle);
      await e.handle.stop();
      const last = clean(ctx, e.handle.takeNew().text).slice(-2_000);
      return { ok: true, text: [`Process ${e.id} (${e.line}): ${was.startsWith("running") ? "stopped" : `had already ${was}`}.`, last].filter(Boolean).join("\n") };
    },
  });

  const check = defineTool({
    name: "http_check",
    description:
      "GET http://127.0.0.1:<port><path> as a started program sees it, to check a web app answers. Retries while it starts (wait_seconds). " +
      "expect: text the page should contain.",
    input: z.object({
      port: z.number().int().min(1).max(65_535),
      path: z.string().max(500).default("/"),
      process: z.number().int().positive().optional(),
      expect: z.string().max(200).optional(),
      wait_seconds: z.number().min(0).max(30).default(5),
    }),
    writes: false,
    async run(a) {
      if (!a.path.startsWith("/") || /[\s#]/.test(a.path)) return { ok: false, text: "Refused: path must start with / and have no spaces." };
      const e = set.get(a.process);
      if (typeof e === "string") return { ok: false, text: `Refused: ${e}.` };
      const until = Date.now() + a.wait_seconds * 1000;
      for (;;) {
        const r = await get(e.handle, a.port, a.path);
        if ("status" in r || Date.now() >= until || !e.handle.running) {
          const what = `GET http://127.0.0.1:${a.port}${a.path}`;
          if (!("status" in r)) {
            const text = `${what}: no answer (${r.error}). Process ${e.id}: ${status(e.handle)}.`;
            return { ok: false, text, command: { command: what, exitCode: 1, http: 0, tail: text } };
          }
          const body = clean(ctx, r.body);
          const found = a.expect === undefined ? null : body.includes(a.expect);
          const ok = r.status >= 200 && r.status < 400 && found !== false;
          const text = [
              `${what}: HTTP ${r.status}${r.type ? `, ${r.type}` : ""}, ${r.bytes} bytes`,
              found === null ? null : found ? `Contains "${a.expect}".` : `Does NOT contain "${a.expect}".`,
              body.slice(0, BODY_LIMIT) + (body.length > BODY_LIMIT ? "\n… (rest of the page left out)" : ""),
            ]
              .filter((l) => l !== null)
              .join("\n");
          // The agent's own record of the check: proof for a web app, like a command's exit code.
          return { ok, text, command: { command: what, exitCode: ok ? 0 : 1, http: r.status, tail: text.slice(0, 1_500) } };
        }
        await new Promise((res) => setTimeout(res, 500));
      }
    },
  });

  return [start, read, stop, check] as AgentTool[];
}

type Got = { status: number; type: string; bytes: number; body: string } | { error: string };

/** One GET, through the process's own network. Redirects are not followed. */
function get(h: ProcessHandle, port: number, path: string): Promise<Got> {
  return new Promise((resolve) => {
    const req = http.request(
      { host: "127.0.0.1", port, path, method: "GET", createConnection: () => h.connect(port), headers: { connection: "close" }, timeout: 5_000 },
      (res) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        res.on("data", (d: Buffer) => {
          bytes += d.length;
          if (bytes <= 256 * 1024) chunks.push(d);
        });
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, type: String(res.headers["content-type"] ?? ""), bytes, body: Buffer.concat(chunks).toString("utf8") }),
        );
        res.on("error", (err) => resolve({ error: err.message }));
      },
    );
    req.on("timeout", () => req.destroy(new Error("no answer in 5 s")));
    req.on("error", (err) => resolve({ error: (err as NodeJS.ErrnoException).code === "ECONNREFUSED" || /ECONNRESET|socket hang up/.test(err.message) ? "nothing listening yet" : err.message }));
    req.end();
  });
}
