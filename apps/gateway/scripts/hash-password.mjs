// Prints a password hash for OUTPOST_PASSWORD_HASH. The password is typed, never echoed or stored.
//   pnpm --filter @outpost/gateway hash-password
import { hashPassword } from "../dist/auth/password.js";

// Reads one line without echoing it. Keeps what arrives after the line break for the next
// read, so piped input ("pass\npass\n") works as well as typing.
let pending = "";
const read = (prompt) =>
  new Promise((resolve) => {
    process.stdout.write(prompt);
    const stdin = process.stdin;
    const take = () => {
      const i = pending.search(/\r|\n/);
      if (i < 0) return false;
      const line = pending.slice(0, i);
      pending = pending.slice(pending[i] === "\r" && pending[i + 1] === "\n" ? i + 2 : i + 1);
      if (stdin.isTTY) stdin.setRawMode(false);
      stdin.off("data", onData);
      stdin.off("end", onEnd);
      stdin.pause();
      process.stdout.write("\n");
      resolve(line);
      return true;
    };
    const onData = (buf) => {
      for (const ch of buf.toString("utf8")) {
        if (ch === "\u0003") process.exit(130); // Ctrl+C
        if (ch === "\u007f" || ch === "\b") pending = pending.slice(0, -1);
        else pending += ch;
      }
      take();
    };
    const onEnd = () => {
      pending += "\n";
      take();
    };
    if (take()) return;
    if (stdin.isTTY) stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
    stdin.on("end", onEnd);
  });

const first = await read("New password (12+ characters): ");
const second = await read("Repeat it: ");
if (first !== second) {
  console.error("The passwords do not match.");
  process.exit(1);
}
try {
  console.log(`\nOUTPOST_PASSWORD_HASH=${await hashPassword(first)}`);
  console.log("\nPut that line in the .env at the repo root.");
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
