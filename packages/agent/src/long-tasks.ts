/**
 * What keeps long tasks cheap and honest. All of it is fixed code on the
 * agent; none of it asks the AI anything extra.
 *
 * - Limits: steps, tokens and minutes per task.
 * - Repeats: the same step giving the same result, or the same error coming
 *   back, stops the task to ask the person instead of spending the budget.
 * - Proof: the agent keeps its own record of the last command it ran. A task
 *   that ran commands finishes with that record attached, not the AI's claim;
 *   if the last run failed, or files changed after it, the AI is sent back
 *   (twice at most) and otherwise the reply is marked "not verified".
 * - Size: tool results are capped (start and end kept), and once the
 *   conversation passes a size limit, older tool results shrink to a line.
 */
import type { Message } from "./gateway.js";

export type TaskLimits = {
  steps: number;
  tokens: number;
  minutes: number;
};

/** Used when a workspace has none of its own. */
export const DEFAULT_TASK_LIMITS: TaskLimits = { steps: 25, tokens: 400_000, minutes: 20 };

/** The most any workspace may set, unless the agent's own settings say otherwise. */
export const MAX_TASK_LIMITS: TaskLimits = { steps: 100, tokens: 2_000_000, minutes: 120 };

/** Each limit within 1 and the agent's cap. */
export function capLimits(wanted: Partial<TaskLimits> | null | undefined, cap: TaskLimits): TaskLimits {
  const one = (k: keyof TaskLimits) => {
    const v = wanted?.[k] ?? DEFAULT_TASK_LIMITS[k];
    return Math.max(1, Math.min(Math.floor(Number.isFinite(v) ? v : DEFAULT_TASK_LIMITS[k]), cap[k]));
  };
  return { steps: one("steps"), tokens: one("tokens"), minutes: one("minutes") };
}

// ---------- repeats ----------

const SAME_LIMIT = 3;

/** An error's gist: its last meaningful lines, without numbers, times and paths that change between runs. */
export function errorGist(text: string): string {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !/^(\$ |Exit code:|Network:|… \()/.test(l));
  return lines
    .slice(-2)
    .join(" | ")
    .replace(/0x[0-9a-f]+/gi, "#")
    .replace(/\d+(\.\d+)?/g, "#")
    .slice(0, 300);
}

export class RepeatWatch {
  private readonly calls = new Map<string, number>();
  private readonly errors = new Map<string, number>();

  /** After each tool result. Returns why to stop, or null. */
  see(tool: string, args: unknown, ok: boolean, text: string): string | null {
    const call = `${tool} ${stable(args)} => ${ok ? "ok" : "error"} ${text.slice(0, 2_000)}`;
    const n = (this.calls.get(call) ?? 0) + 1;
    this.calls.set(call, n);
    if (n >= SAME_LIMIT) return `the same ${tool} step gave the same result ${n} times`;
    if (!ok) {
      const gist = errorGist(text);
      if (gist) {
        const m = (this.errors.get(gist) ?? 0) + 1;
        this.errors.set(gist, m);
        if (m >= SAME_LIMIT) return `the same error came back ${m} times: ${gist.replaceAll("#", "…").slice(0, 200)}`;
      }
    }
    return null;
  }
}

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${k}:${stable((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

// ---------- proof ----------

/** What a command tool reports about a run, from the agent's own records. */
export type CommandRecord = {
  command: string;
  exitCode: number | null;
  ended?: string;
  tail: string;
  /** For http_check: the answer's status (0: no answer). exitCode is then 0 for a good answer, 1 otherwise. */
  http?: number;
};

export type Proof = {
  command: string;
  exitCode: number | null;
  /** The end of its output. */
  tail: string;
  /** For an http_check: the status it got (0: no answer). */
  http?: number;
  step: number;
  /** True when the last run succeeded and nothing changed after it. */
  verified: boolean;
  /** Why it is not verified. */
  note?: string;
};

const MAX_PUSHBACKS = 2;

export class ProofTracker {
  private last: (CommandRecord & { step: number }) | null = null;
  private changedAfter: string | null = null;
  private pushbacks = 0;

  ran(step: number, rec: CommandRecord) {
    this.last = { ...rec, step };
    this.changedAfter = null;
  }

  /** A tool that changes files ran (not a command). */
  changed(tool: string) {
    if (this.last) this.changedAfter = tool;
  }

  private problem(): string | null {
    if (!this.last) return null;
    if (this.last.ended === "stopped") return null; // the person stopped it: nothing to prove
    if (this.last.ended === "timeout") return `the last command (${this.last.command}) ran past its time limit`;
    if (this.last.http !== undefined && this.last.exitCode !== 0) {
      return `the last check (${this.last.command}) got ${this.last.http ? `HTTP ${this.last.http}` : "no answer"}${this.last.http >= 200 && this.last.http < 400 ? " without the expected text" : ""}`;
    }
    if (this.last.exitCode !== 0) return `the last command (${this.last.command}) failed with exit code ${this.last.exitCode ?? "none"}`;
    if (this.changedAfter) return `files changed (${this.changedAfter}) after the last command run (${this.last.command}), so it was not run again`;
    return null;
  }

  /** When the AI wants to finish: a message to send it back with, or null to let it finish. */
  pushback(): string | null {
    const p = this.problem();
    if (!p || this.pushbacks >= MAX_PUSHBACKS) return null;
    this.pushbacks++;
    return (
      `Before finishing: ${p}. Fix it and run it again to show it works. ` +
      "If it can't be made to work, finish and say plainly what does not work; don't claim it works."
    );
  }

  /** Attached to the final reply: null when the task ran no commands. */
  proof(): Proof | null {
    if (!this.last) return null;
    const p = this.problem();
    return {
      command: this.last.command,
      exitCode: this.last.exitCode,
      http: this.last.http,
      tail: this.last.tail.slice(-1_500),
      step: this.last.step,
      verified: !p,
      note: p ?? undefined,
    };
  }
}

// ---------- size ----------

/** Characters of one tool result the AI gets: the start and the end. */
export const RESULT_LIMIT = { head: 4_000, tail: 8_000 };

export function capResult(text: string): string {
  const { head, tail } = RESULT_LIMIT;
  if (text.length <= head + tail + 200) return text;
  return `${text.slice(0, head)}\n… (${text.length - head - tail} characters left out) …\n${text.slice(-tail)}`;
}

/** The conversation, past which older steps shrink (about 15k tokens). */
export const HISTORY_LIMIT_CHARS = 60_000;
/** The newest messages always stay whole. */
const KEEP_WHOLE = 8;

const size = (m: Message[]) => m.reduce((n, x) => n + x.content.length, 0);

/**
 * Keep the conversation under the limit, in place. First older tool results
 * shrink to their first line; then, if needed, turns before `keepFrom` (the
 * current instruction) are left out, with a note. Returns how many messages changed.
 */
export function compactHistory(
  messages: Message[],
  keepFrom: number,
  limit = HISTORY_LIMIT_CHARS,
): { shortened: number; dropped: number; keepFrom: number } {
  let shortened = 0;
  let dropped = 0;
  if (size(messages) <= limit) return { shortened, dropped, keepFrom };
  const end = messages.length - KEEP_WHOLE;
  for (let i = 0; i < end && size(messages) > limit; i++) {
    const m = messages[i]!;
    if (m.role === "user" && m.content.startsWith("TOOL RESULT for ") && !m.content.includes("(older result shortened)")) {
      const [header = ""] = m.content.split("\n");
      const body = m.content.split("\n<<<\n")[1]?.split("\n>>>")[0] ?? "";
      const first = body.split("\n").find((l) => l.trim()) ?? "";
      messages[i] = { role: "user", content: `${header}\n<<<\n${first.slice(0, 200)}\n(older result shortened)\n>>>` };
      shortened++;
    }
  }
  // Still too big: leave out earlier instructions and their steps, never the current one.
  let from = keepFrom;
  const instructionAtStart = () => messages[0]?.role === "user" && !/^(TOOL RESULT for |Your last reply|Before finishing|\()/.test(messages[0].content);
  while (from > 0 && (size(messages) > limit || (dropped > 0 && !instructionAtStart()))) {
    messages.splice(0, 1);
    from--;
    dropped++;
  }
  if (dropped) {
    messages.unshift(
      { role: "user", content: `(${dropped} earlier messages of this conversation were left out to save space.)` },
      { role: "assistant", content: '{"action":"finish","tool":"","arguments":"{}","message":"Noted."}' },
    );
    from += 2;
  }
  return { shortened, dropped, keepFrom: from };
}
