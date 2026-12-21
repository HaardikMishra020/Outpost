// Prints a password hash for OUTPOST_PASSWORD_HASH. The password is typed, never echoed or stored.
//   pnpm --filter @outpost/server hash-password
import { hashPassword } from "../dist/auth/password.js";

const read = (prompt) =>
  new Promise((resolve) => {
    process.stdout.write(prompt);
    const stdin = process.stdin;
    if (stdin.isTTY) stdin.setRawMode(true);
    let value = "";
    const onData = (buf) => {
      for (const ch of buf.toString("utf8")) {
        if (ch === "\r" || ch === "\n") {
          if (stdin.isTTY) stdin.setRawMode(false);
          stdin.off("data", onData);
          stdin.pause();
          process.stdout.write("\n");
          return resolve(value);
        }
        if (ch === "\u0003") process.exit(130); // Ctrl+C
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.resume();
    stdin.on("data", onData);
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
