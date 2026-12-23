import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PathGuard } from "@outpost/agent";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkEnvironmentTool, describe as describeRun, runCommandTool } from "../src/commands/command-tools.js";
import { hostAllowed, openGate, privateAddress } from "../src/commands/net-gate.js";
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

let root: string;
let guard: PathGuard;
beforeAll(async () => {
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "outpost-cmd-")));
  fs.writeFileSync(path.join(root, "hello.py"), "import sys\nprint('hello', *sys.argv[1:])\n");
  fs.writeFileSync(path.join(root, "loop.py"), "import time\nfor i in range(100):\n    print('tick', i, flush=True)\n    time.sleep(0.1)\n");
  fs.writeFileSync(path.join(root, "loud.py"), "print('x' * 50000)\nprint('THE END')\n");
  fs.writeFileSync(path.join(root, "env.py"), "import os\nprint(sorted(os.environ))\n");
  fs.writeFileSync(path.join(root, ".env"), "AI_GATEWAY_KEY=air_should_never_show\n");
  fs.mkdirSync(path.join(root, "sub"));
  guard = await PathGuard.create(root);
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

describe("the sandbox setting", () => {
  it("is off unless it can really sandbox, and says why; none must be asked for by name", async () => {
    const auto = await Sandbox.detect("auto");
    if (process.platform !== "linux") {
      expect(auto.kind).toBe("off");
      expect(auto.reason).toMatch(/needs Linux/);
      await expect(Sandbox.detect("bwrap")).rejects.toThrow(/needs Linux/);
    }
    expect((await Sandbox.detect("off")).available).toBe(false);
    expect((await Sandbox.detect("none")).kind).toBe("none");
  });
});

describe.skipIf(!hasPython)("run_command without a sandbox (development setting)", async () => {
  const sandbox = await Sandbox.detect("none");
  const tool = () => runCommandTool({ sandbox, guard, hosts: [], maxSeconds: 30 });

  it("runs a program with its arguments and no shell, and reports the exit code", async () => {
    const r = await tool().run({ program: py, args: ["hello.py", "a b", "$(whoami)", "&&", "x"], cwd: "." });
    expect(r.ok).toBe(true);
    expect(r.text).toContain("Exit code: 0");
    // The arguments arrive as they are: nothing was expanded or split by a shell.
    expect(r.text).toContain("hello a b $(whoami) && x");
  });

  it("refuses blocked commands and folders outside the workspace before running anything", async () => {
    const t = tool();
    expect(await t.preview!({ program: "sudo", args: ["ls"], cwd: "." })).toMatchObject({ ok: false });
    expect(await t.preview!({ program: py, args: ["hello.py"], cwd: "../" })).toMatchObject({ ok: false });
    expect(await t.preview!({ program: py, args: ["hello.py"], cwd: "missing" })).toMatchObject({ ok: false, reason: expect.stringMatching(/does not exist/) });
    expect(await t.run({ program: "cat", args: [".env"], cwd: "." })).toMatchObject({ ok: false, text: expect.stringMatching(/^Refused/) });
    const p = await t.preview!({ program: py, args: ["hello.py"], cwd: "sub" });
    expect(p).toMatchObject({ ok: true, action: "Run command", target: `${py} hello.py`, warning: expect.stringMatching(/without a sandbox/) });
  });

  it("gives each command's own risk to the approval, from the fixed rules", () => {
    const t = tool();
    expect(t.risk!({ program: py, args: ["--version"], cwd: "." })).toBe("safe");
    expect(t.risk!({ program: py, args: ["hello.py"], cwd: "." })).toBe("normal");
    expect(t.risk!({ program: py, args: ["-c", "1"], cwd: "." })).toBe("risky");
  });

  it("passes no secrets in the environment", async () => {
    process.env.AI_GATEWAY_KEY_TEST_ONLY = "air_x";
    const r = await tool().run({ program: py, args: ["env.py"], cwd: "." });
    delete process.env.AI_GATEWAY_KEY_TEST_ONLY;
    expect(r.text).not.toContain("AI_GATEWAY_KEY");
  });

  it("streams output as it comes, and Stop ends the command", async () => {
    const chunks: string[] = [];
    const abort = new AbortController();
    const t0 = Date.now();
    const p = tool().run({ program: py, args: ["loop.py"], cwd: "." }, { signal: abort.signal, output: (s) => chunks.push(s) });
    await waitFor(() => chunks.join("").includes("tick 3"));
    abort.abort();
    const r = await p;
    expect(r.ok).toBe(false);
    expect(r.text).toContain("Stopped by the user.");
    expect(Date.now() - t0).toBeLessThan(8_000);
  });

  it("stops at the time limit", async () => {
    const r = await tool().run({ program: py, args: ["loop.py"], cwd: ".", timeout_seconds: 1 });
    expect(r.ok).toBe(false);
    expect(r.text).toMatch(/time limit of 1 s/);
  });

  it("keeps the start and the end of long output for the AI", async () => {
    const r = await tool().run({ program: py, args: ["loud.py"], cwd: "." });
    expect(r.text).toContain("THE END");
    expect(r.text).toMatch(/characters left out/);
    expect(r.text.length).toBeLessThan(15_000);
  });

  it("says when a program does not exist", async () => {
    const r = await tool().run({ program: "no-such-program-xyz", args: [], cwd: "." });
    expect(r.ok).toBe(false);
    expect(r.text).toMatch(/Exit code: 127|not (found|recognized)/);
  });

  it("check_environment reports Python and the network rules", async () => {
    const r = await checkEnvironmentTool({ sandbox, guard, hosts: ["pypi.org"], maxSeconds: 30 }).run({});
    expect(r.text).toMatch(/Python: Python 3\./);
    expect(r.text).toContain("Network for commands: not limited (no sandbox on this server)");
    expect(r.text).toContain("Sandbox: none");
    expect(r.text).toContain("System packages can't be installed from here");
    // With the shell tool, it says how to install one instead.
    const withShell = await checkEnvironmentTool({ sandbox, guard, hosts: [], maxSeconds: 30, shell: true }).run({});
    expect(withShell.text).toContain("install a missing one with the shell tool");
  });
});

describe("what the AI is told about a command", () => {
  it("cleans the workspace path and secrets out of the output", () => {
    const out = { code: 1, head: `${root}/x failed key=air_abcdefghijklmnopqrstuvwxyz0123456789\n`, tail: "", bytes: 60, chars: 0, ms: 1200, network: null };
    out.tail = out.head;
    out.chars = out.head.length;
    const text = describeRun({ program: "python3", args: ["x.py"] }, out, root, 60);
    expect(text).toContain("Exit code: 1 (1.2 s)");
    expect(text).not.toContain(root);
    expect(text).not.toContain("air_abcdefghijklmnopqrstuvwxyz0123456789");
  });
});

describe("the network gate", () => {
  it("matches only allowed hosts, and knows private addresses", () => {
    expect(hostAllowed("pypi.org", ["pypi.org"])).toBe(true);
    expect(hostAllowed("PYPI.ORG.", ["pypi.org"])).toBe(true);
    expect(hostAllowed("evilpypi.org", ["pypi.org"])).toBe(false);
    expect(hostAllowed("pypi.org.evil.com", ["pypi.org"])).toBe(false);
    expect(hostAllowed("files.pythonhosted.org", [".pythonhosted.org"])).toBe(true);
    expect(hostAllowed("pythonhosted.org", [".pythonhosted.org"])).toBe(false);
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"]) {
      expect(privateAddress(ip), ip).toBe(true);
    }
    for (const ip of ["151.101.0.223", "8.8.8.8", "2a04:4e42::223"]) expect(privateAddress(ip), ip).toBe(false);
  });

  it.skipIf(process.platform === "win32")("lets through only CONNECT to allowed hosts on 443, and never to private addresses", async () => {
    const gate = await openGate(["localhost", "allowed.invalid"]);
    try {
      const ask = (target: string) =>
        new Promise<string>((resolve) => {
          const s = net.connect(gate.socket);
          s.on("connect", () => s.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`));
          s.once("data", (d) => {
            resolve(d.toString().split("\r\n")[0]!);
            s.destroy();
          });
          s.on("error", () => resolve("error"));
        });
      expect(await ask("example.com:443")).toMatch(/403/);
      expect(await ask("localhost:80")).toMatch(/403/);
      expect(await ask("localhost:443")).toMatch(/403/); // private address
      expect(await ask("allowed.invalid:443")).toMatch(/403/); // can't be found
      const plain = await new Promise<number>((resolve) => {
        http.get({ socketPath: gate.socket, path: "http://example.com/" }, (res) => resolve(res.statusCode ?? 0)).on("error", () => resolve(0));
      });
      expect(plain).toBe(403);
      expect(gate.report.refused).toEqual(expect.arrayContaining(["example.com", "localhost"]));
      expect(gate.report.allowed).toEqual([]);
    } finally {
      gate.close();
    }
  });
});

/** Real bubblewrap: runs where it is installed and works (Linux; see deploy/linux-check.Dockerfile). */
describe("run_command in the bubblewrap sandbox", async () => {
  const sandbox = await Sandbox.detect("auto");
  const run = sandbox.kind === "bwrap" ? it : it.skip;
  const tool = () => runCommandTool({ sandbox, guard, hosts: [], maxSeconds: 30 });
  /** Runs a script from a file: inline code would be judged risky, and its words would show in the command line. */
  const sh = (script: string, hosts: string[] = []) => {
    const name = `t${Math.random().toString(36).slice(2)}.py`;
    fs.writeFileSync(path.join(root, name), script);
    return runCommandTool({ sandbox, guard, hosts, maxSeconds: 30 }).run({ program: "python3", args: [name], cwd: "." });
  };

  run("can change the workspace and nothing else", async () => {
    const r = await sh(
      [
        "import os, pathlib",
        "pathlib.Path('made-in-sandbox.txt').write_text('ok')",
        "for p in ['/usr/x', '/etc/x', '/home/outpost/x', '/root/x', '/run/x']:",
        "    try:",
        "        open(p, 'w'); print('WROTE', p)",
        "    except OSError as e: print('no', p)",
      ].join("\n"),
    );
    expect(r.text).toContain("no /usr/x");
    expect(r.text).not.toContain("WROTE");
    expect(fs.readFileSync(path.join(root, "made-in-sandbox.txt"), "utf8")).toBe("ok");
  });

  run("hides protected files and the rest of the machine", async () => {
    const r = await sh(
      [
        "import os",
        "try:",
        "    print('ENV=' + repr(open('.env').read()))",
        "except OSError as e: print('ENV hidden', e.errno)",
        "print('HOME=' + repr(os.listdir('/home') if os.path.exists('/home') else None))",
        "print('KEYS=' + repr([k for k in os.environ if 'KEY' in k or 'TOKEN' in k]))",
      ].join("\n"),
    );
    expect(r.text).toMatch(/ENV=''|ENV hidden/);
    expect(r.text).not.toContain("air_should_never_show");
    expect(r.text).toContain("HOME=None");
    expect(r.text).toContain("KEYS=[]");
  });

  run("has no network unless sites are allowed", async () => {
    const r = await sh("import socket\ntry:\n    socket.create_connection(('1.1.1.1', 443), 3); print('CONNECTED')\nexcept OSError as e: print('no network', e.errno)");
    expect(r.text).toContain("no network");
    expect(r.text).not.toContain("CONNECTED");
  });

  run("reaches only allowed sites through the gate when some are allowed", async () => {
    const r = await sh(
      "import os, urllib.request\ntry:\n    urllib.request.urlopen('https://example.com', timeout=5); print('FETCHED')\nexcept Exception as e: print('refused', e)\nprint('PROXY=' + os.environ.get('HTTPS_PROXY', ''))",
      ["allowed.invalid"],
    );
    expect(r.text).not.toContain("FETCHED");
    expect(r.text).toContain("PROXY=http://127.0.0.1:3128");
    expect(r.text).toMatch(/refused example\.com/);
  });

  run("makes a venv and runs a script with it", async () => {
    const t = tool();
    expect((await t.run({ program: "python3", args: ["-m", "venv", ".venv"], cwd: ".", timeout_seconds: 120 })).ok).toBe(true);
    const r = await t.run({ program: ".venv/bin/python", args: ["hello.py", "venv"], cwd: "." });
    expect(r.text).toContain("hello venv");
  });

  // Needs the internet: OUTPOST_TEST_NETWORK=1.
  (sandbox.kind === "bwrap" && process.env.OUTPOST_TEST_NETWORK === "1" ? it : it.skip)("installs a package from PyPI through the gate", async () => {
    const t = runCommandTool({ sandbox, guard, hosts: ["pypi.org", "files.pythonhosted.org"], maxSeconds: 300 });
    if (!fs.existsSync(path.join(root, ".venv"))) await t.run({ program: "python3", args: ["-m", "venv", ".venv"], cwd: ".", timeout_seconds: 120 });
    const r = await t.run({ program: ".venv/bin/pip", args: ["install", "six"], cwd: ".", timeout_seconds: 240 });
    expect(r.text).toContain("Successfully installed six");
    expect(r.text).toMatch(/Network: reached [^\n]*pypi\.org/);
  }, 300_000);

  run("Stop ends everything the command started", async () => {
    const abort = new AbortController();
    const chunks: string[] = [];
    fs.writeFileSync(path.join(root, "spawner.py"), "import subprocess, time\nsubprocess.Popen(['sleep', '300'])\nprint('started', flush=True)\ntime.sleep(300)\n");
    const p = tool().run(
      { program: "python3", args: ["spawner.py"], cwd: "." },
      { signal: abort.signal, output: (s) => chunks.push(s) },
    );
    await waitFor(() => chunks.join("").includes("started"));
    abort.abort();
    expect((await p).text).toContain("Stopped by the user.");
  });
});

async function waitFor(cond: () => boolean, ms = 10_000) {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 50));
  }
}
