import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PathGuard, type AgentTool } from "@outpost/agent";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MAX_PROCESSES, ProcessSet, processTools } from "../src/commands/process-tools.js";
import { Sandbox } from "../src/commands/sandbox.js";

const py = process.platform === "win32" ? "python" : "python3";
const hasPython = (() => {
  try {
    execFileSync(py, ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

// Not HTTPServer: it looks up the machine's name before it listens, which takes many seconds on some Macs.
const SERVER = `import http.server, os, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("folders: " + ", ".join(sorted(d for d in os.listdir(".") if os.path.isdir(d)))).encode()
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("content-type", "text/plain")
        self.end_headers()
        self.wfile.write(body)
port = int(sys.argv[1])
print("listening on", port, flush=True)
socketserver.TCPServer(("127.0.0.1", port), H).serve_forever()
`;

let root: string;
let guard: PathGuard;
beforeAll(async () => {
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-proc-")));
  fs.writeFileSync(path.join(root, "server.py"), SERVER);
  fs.writeFileSync(path.join(root, "fails.py"), "import sys\nprint('oops', flush=True)\nsys.exit(3)\n");
  fs.writeFileSync(path.join(root, "chatty.py"), "import time\nfor i in range(20000):\n    print('line', i)\ntime.sleep(30)\n");
  fs.mkdirSync(path.join(root, "alpha"));
  fs.mkdirSync(path.join(root, "beta"));
  guard = await PathGuard.create(root);
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

/** Whether something on this machine's own 127.0.0.1 answers on the port. */
const hostListens = (port: number) =>
  new Promise<boolean>((resolve) => {
    const s = net.connect(port, "127.0.0.1");
    s.on("connect", () => {
      s.destroy();
      resolve(true);
    });
    s.on("error", () => resolve(false));
  });

for (const kind of ["none", "bwrap"] as const) {
  describe(`programs that keep running (${kind === "none" ? "no sandbox, development setting" : "bubblewrap sandbox"})`, async () => {
    const sandbox = await Sandbox.detect(kind === "none" ? "none" : "auto");
    const usable = hasPython && sandbox.kind === kind;
    const run = usable ? it : it.skip;
    const tools = () => {
      const set = new ProcessSet();
      const [start, read, stop, check] = processTools({ sandbox, guard, hosts: [], maxSeconds: 30 }, set) as AgentTool[];
      return { set, start: start!, read: read!, stop: stop!, check: check! };
    };
    const program = kind === "none" ? py : "python3";

    run("starts a web app, checks it answers through its own network, reads its log, and stops it", async () => {
      const t = tools();
      const port = await freePort();
      try {
        const started = await t.start.run({ program, args: ["server.py", String(port)], cwd: "." });
        expect(started.ok).toBe(true);
        expect(started.text).toMatch(/^Process 1: \$ /);
        expect(started.text).toContain("Status: running");
        expect(started.text).toContain(`listening on ${port}`);

        const good = await t.check.run({ port, path: "/", expect: "alpha", wait_seconds: 10 });
        expect(good.ok).toBe(true);
        expect(good.text).toMatch(new RegExp(`GET http://127.0.0.1:${port}/: HTTP 200, text/plain`));
        expect(good.text).toContain("folders: alpha, beta");
        expect(good.command).toMatchObject({ command: `GET http://127.0.0.1:${port}/`, exitCode: 0, http: 200 });

        const missing = await t.check.run({ port, path: "/nope", wait_seconds: 0 });
        expect(missing).toMatchObject({ ok: false, command: { http: 404, exitCode: 1 } });
        const wrong = await t.check.run({ port, path: "/", expect: "gamma", wait_seconds: 0 });
        expect(wrong.ok).toBe(false);
        expect(wrong.text).toContain('Does NOT contain "gamma"');
        const nothing = await t.check.run({ port: port === 65_000 ? 65_001 : 65_000, path: "/", wait_seconds: 0 });
        expect(nothing).toMatchObject({ ok: false, command: { http: 0 } });
        expect(nothing.text).toContain("nothing listening");
        expect((await t.check.run({ port, path: "http://evil.example/", wait_seconds: 0 })).text).toMatch(/^Refused/);

        // In the sandbox the app has its own network: this machine's 127.0.0.1 doesn't have it.
        expect(await hostListens(port)).toBe(kind === "none");

        const log = await t.read.run({ wait_seconds: 2 });
        expect(log.text).toMatch(/^Process 1: running/);
        expect(log.text).toContain("GET / HTTP/1.1");
        expect((await t.read.run({ wait_seconds: 0 })).text).toContain("(no new output)");

        const stopped = await t.stop.run({ process: 1 });
        expect(stopped.text).toMatch(/^Process 1 \(.*server\.py.*\): stopped\./);
        expect((await t.read.run({ process: 1, wait_seconds: 0 })).text).toMatch(/^Process 1: stopped/);
        expect((await t.check.run({ process: 1, port, path: "/", wait_seconds: 0 })).ok).toBe(false);
      } finally {
        await t.set.stopAll();
      }
    });

    run("reports a program that ends at once, with its exit code", async () => {
      const t = tools();
      const r = await t.start.run({ program, args: ["fails.py"], cwd: "." });
      expect(r.ok).toBe(false);
      expect(r.text).toContain("Status: exited with code 3");
      expect(r.text).toContain("oops");
    });

    run(`keeps at most ${MAX_PROCESSES} running per task, and stops them all at the end`, async () => {
      const t = tools();
      for (let i = 0; i < MAX_PROCESSES; i++) {
        expect((await t.start.run({ program, args: ["server.py", String(await freePort())], cwd: "." })).ok).toBe(true);
      }
      expect(await t.start.preview!({ program, args: ["server.py", "1"], cwd: "." })).toMatchObject({ ok: false, reason: expect.stringMatching(/already running/) });
      expect((await t.read.run({ wait_seconds: 0 })).text).toMatch(/several are running: give the process number/);
      const stopped = await t.set.stopAll();
      expect(stopped.map((e) => e.id)).toEqual([1, 2, 3]);
      expect(t.set.running).toHaveLength(0);
    });

    run("keeps only the newest output, and says how much was left out", async () => {
      const t = tools();
      try {
        const r = await t.start.run({ program, args: ["chatty.py"], cwd: "." });
        expect(r.text).toMatch(/earlier characters left out/);
        expect(r.text).toContain("line 19999");
        expect(r.text.length).toBeLessThan(9_000);
      } finally {
        await t.set.stopAll();
      }
    });

    run("refuses what run_command refuses, before starting anything", async () => {
      const t = tools();
      expect(await t.start.preview!({ program: "sudo", args: ["python3"], cwd: "." })).toMatchObject({ ok: false });
      expect(await t.start.preview!({ program, args: ["server.py"], cwd: "../" })).toMatchObject({ ok: false });
      expect(t.start.risk!({ program, args: ["server.py"], cwd: "." })).toBe("risky");
      const p = await t.start.preview!({ program, args: ["server.py", "8000"], cwd: "." });
      expect(p).toMatchObject({ ok: true, action: "Start program", detail: expect.stringContaining("when this task ends") });
      expect((await t.read.run({ wait_seconds: 0 })).text).toMatch(/no process was started/);
    });
  });
}
