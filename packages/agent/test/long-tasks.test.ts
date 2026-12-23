import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { argsSignature, buildInstructions, runAgent, type AgentEvent } from "../src/agent.js";
import type { Message } from "../src/gateway.js";
import { PathGuard } from "../src/guard.js";
import { capLimits, capResult, compactHistory, errorGist, MAX_TASK_LIMITS, RepeatWatch } from "../src/long-tasks.js";
import { defineTool, outpostTools, type AgentTool } from "../src/tools.js";
import { call, fakeGateway, finish } from "./fake-gateway.js";

let base: string;
let guard: PathGuard;
beforeEach(async () => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-long-")));
  fs.mkdirSync(path.join(base, "ws"));
  guard = await PathGuard.create(path.join(base, "ws"));
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

/** A command tool whose exit codes are scripted, run after run. */
function fakeCommand(codes: number[]): AgentTool {
  let i = 0;
  return defineTool({
    name: "run_command",
    description: "Run a program.",
    input: z.object({ program: z.string(), args: z.array(z.string()).default([]) }),
    writes: true,
    run: async (a) => {
      const code = codes[i++] ?? 0;
      const out = code === 0 ? "3 folders\n" : `Traceback\nNameError: name 'x${i}' is not defined at line ${i}\n`;
      return {
        ok: code === 0,
        text: `$ ${a.program}\nExit code: ${code}\n${out}`,
        command: { command: [a.program, ...a.args].join(" "), exitCode: code, tail: out },
      };
    },
  });
}

async function run(answers: Parameters<typeof fakeGateway>[0], extra: Partial<Parameters<typeof runAgent>[0]> = {}) {
  const gw = fakeGateway(answers);
  const events: AgentEvent[] = [];
  const result = await runAgent({
    gateway: gw.client,
    tools: [...outpostTools(guard), fakeCommand(extra.tools ? [] : [1, 0])],
    instruction: "Make app.py list the folders",
    onEvent: (e) => events.push(e),
    ...extra,
  });
  return { ...gw, events, result };
}

describe("task limits", () => {
  it("stops at the step limit and says how to go on", async () => {
    const { result, events } = await run(
      [call("list_folder", { path: "." }), call("list_folder", { path: "." }), call("create_folder", { path: "a" })],
      { limits: { steps: 2, tokens: 1e6, minutes: 5 } },
    );
    expect(result.status).toBe("stopped");
    expect(result.reason).toBe("steps");
    expect(result.message).toContain("2 steps");
    expect(events.at(-1)).toMatchObject({ type: "stopped", reason: "reached the limit of 2 steps" });
  });

  it("stops at the token limit, counting the gateway's usage", async () => {
    const answers = [call("list_folder", { path: "." }), call("list_folder", { path: "sub" }), finish("Done.")].map((a) => ({
      ...a,
      usage: { input_tokens: 600, output_tokens: 10 },
    }));
    const { result, events } = await run(answers, { limits: { steps: 10, tokens: 1_000, minutes: 5 } });
    expect(result.reason).toBe("tokens");
    expect(result.tokens).toBe(1_220);
    const progress = events.filter((e) => e.type === "progress");
    expect(progress.map((p) => (p as { tokens: number }).tokens)).toEqual([610, 1_220]);
  });

  it("stops at the time limit, also ending a running tool", async () => {
    const slow = defineTool({
      name: "wait",
      description: "Wait.",
      input: z.object({}),
      run: (_a, ctx) =>
        new Promise((resolve) => ctx?.signal?.addEventListener("abort", () => resolve({ ok: false, text: "Stopped." }))),
    });
    const gw = fakeGateway([call("wait", {}), finish("never")]);
    const started = Date.now();
    const result = await runAgent({
      gateway: gw.client,
      tools: [slow],
      instruction: "wait",
      limits: { steps: 5, tokens: 1e6, minutes: 0.002 }, // about 120 ms
    });
    expect(result.reason).toBe("minutes");
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  it("keeps a workspace's limits within the agent's caps", () => {
    expect(capLimits(null, MAX_TASK_LIMITS)).toEqual({ steps: 25, tokens: 400_000, minutes: 20 });
    expect(capLimits({ steps: 500, tokens: 10, minutes: 0 }, MAX_TASK_LIMITS)).toEqual({ steps: 100, tokens: 10, minutes: 1 });
  });
});

describe("proof before finishing", () => {
  it("sends the AI back when the last run failed, and attaches the passing run as proof", async () => {
    const { result, events, requests } = await run([
      call("run_command", { program: "python3", args: ["app.py"] }),
      finish("It works."), // the run failed: sent back
      call("run_command", { program: "python3", args: ["app.py"] }),
      finish("It works: 3 folders."),
    ]);
    expect(result.status).toBe("finished");
    expect(events.some((e) => e.type === "sent_back")).toBe(true);
    expect(requests[2].input.at(-1).content).toContain("failed with exit code 1");
    expect(result.proof).toMatchObject({ command: "python3 app.py", exitCode: 0, verified: true });
    expect(result.proof!.tail).toContain("3 folders");
  });

  it("does not count a run as proof once files changed after it", async () => {
    const { result } = await run([
      call("run_command", { program: "python3", args: ["app.py"] }), // fails
      call("run_command", { program: "python3", args: ["app.py"] }), // passes
      call("create_folder", { path: "later" }),
      finish("Done."), // sent back: changed after the run
      finish("Done."), // sent back again
      finish("Done, not run again."), // let through, marked not verified
    ]);
    expect(result.status).toBe("finished");
    expect(result.proof).toMatchObject({ verified: false });
    expect(result.proof!.note).toContain("after the last command run");
  });

  it("has no proof when no commands ran", async () => {
    const { result } = await run([call("create_folder", { path: "a" }), finish("Done.")]);
    expect(result.proof).toBeNull();
  });
});

describe("repeats", () => {
  it("stops when the same step gives the same result three times", async () => {
    const { result } = await run([
      call("read_file", { path: "missing.txt" }),
      call("read_file", { path: "missing.txt" }),
      call("read_file", { path: "missing.txt" }),
      finish("never"),
    ]);
    expect(result.reason).toBe("repeat");
    expect(result.message).toContain("same read_file step");
  });

  it("stops when the same error comes back, even with changing numbers", () => {
    const w = new RepeatWatch();
    const err = (n: number) => `$ python3 app.py\nExit code: 1 (0.${n} s)\nTraceback\nNameError: name 'x' is not defined, line ${n}`;
    expect(w.see("run_command", { a: 1 }, false, err(1))).toBeNull();
    expect(w.see("edit_file", { a: 2 }, true, "ok")).toBeNull();
    expect(w.see("run_command", { a: 3 }, false, err(2))).toBeNull();
    expect(w.see("run_command", { a: 4 }, false, err(3))).toContain("same error came back 3 times");
    expect(errorGist(err(7))).toBe(errorGist(err(42)));
  });
});

describe("size", () => {
  it("keeps the start and end of a long tool result", () => {
    const long = `START${"x".repeat(50_000)}END`;
    const c = capResult(long);
    expect(c.length).toBeLessThan(13_000);
    expect(c.startsWith("START")).toBe(true);
    expect(c.endsWith("END")).toBe(true);
    expect(capResult("short")).toBe("short");
  });

  it("shortens older tool results first, keeping the newest whole", () => {
    const big = (i: number) => `TOOL RESULT for read_file (ok):\n<<<\nline one of ${i}\n${"y".repeat(5_000)}\n>>>`;
    const msgs: Message[] = [{ role: "user", content: "Do it" }];
    for (let i = 0; i < 20; i++) msgs.push({ role: "assistant", content: "{}" }, { role: "user", content: big(i) });
    const r = compactHistory(msgs, 0, 30_000);
    expect(r.shortened).toBeGreaterThan(0);
    expect(r.dropped).toBe(0);
    expect(msgs[2]!.content).toContain("line one of 0");
    expect(msgs[2]!.content).toContain("(older result shortened)");
    expect(msgs.at(-1)!.content).toBe(big(19));
    expect(msgs[0]!.content).toBe("Do it");
  });

  it("leaves out earlier instructions when shortening is not enough, never the current one", () => {
    const msgs: Message[] = [];
    for (let i = 0; i < 6; i++) msgs.push({ role: "user", content: `old ${i} ${"z".repeat(10_000)}` }, { role: "assistant", content: "{}" });
    msgs.push({ role: "user", content: "the current instruction" });
    const r = compactHistory(msgs, msgs.length - 1, 20_000);
    expect(r.dropped).toBeGreaterThan(0);
    expect(msgs[0]!.content).toContain("earlier messages of this conversation were left out");
    expect(msgs[r.keepFrom]!.content).toBe("the current instruction");
    // What is kept starts with a user instruction, not half of an earlier turn.
    expect(msgs[2]!.role).toBe("user");
  });

  it("describes tools briefly, with compact arguments", () => {
    const sig = argsSignature(z.toJSONSchema(z.object({ path: z.string(), head: z.number().int().optional(), sort: z.enum(["a", "b"]).optional() })));
    expect(sig).toBe('{path: string, head?: int, sort?: "a"|"b"}');
    const ins = buildInstructions(outpostTools(guard));
    expect(ins).not.toContain('"$schema"');
    expect(ins).toContain("create_folder{path: string}");
  });
});
