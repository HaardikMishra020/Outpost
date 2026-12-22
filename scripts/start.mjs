/**
 * Runs the gateway and the agent together on one machine (the laptop setup).
 * On real servers each runs on its own: `pnpm start:gateway` on the central
 * instance, `pnpm start:agent` on each server. Ctrl+C stops both.
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const procs = [
  ["gateway", path.join(root, "apps", "gateway")],
  ["agent  ", path.join(root, "apps", "agent")],
].map(([name, cwd]) => {
  const p = spawn(process.execPath, ["--enable-source-maps", "dist/main.js"], { cwd, stdio: ["ignore", "pipe", "pipe"] });
  const prefix = (stream, out) => {
    let rest = "";
    stream.on("data", (d) => {
      const lines = (rest + d.toString()).split("\n");
      rest = lines.pop() ?? "";
      for (const l of lines) out.write(`${name} | ${l}\n`);
    });
  };
  prefix(p.stdout, process.stdout);
  prefix(p.stderr, process.stderr);
  p.on("exit", (code) => {
    console.log(`${name} | exited (${code ?? "signal"}); stopping the other.`);
    stop(code ?? 1);
  });
  return p;
});

let stopping = false;
function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  for (const p of procs) if (p.exitCode === null) p.kill();
  setTimeout(() => process.exit(code), 500);
}
process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));
