// Set a user's password (and optionally make them an active admin) directly in the database.
// For the machine's operator: e.g. when the only admin forgot their password.
//   pnpm set-password <username> [--admin]
//   pnpm set-password <username> --reset-2fa   (turn off two-factor sign-in; the password stays)
// Creates the user if it does not exist. The password is typed, never echoed or stored in plain text.
import { DatabaseSync } from "node:sqlite";
import { hashPassword } from "../dist/auth/password.js";
import { loadConfig } from "../dist/config.js";
import { Database } from "../dist/db/database.js";

const [username, flag] = process.argv.slice(2);
if (!username || (flag && flag !== "--admin" && flag !== "--reset-2fa")) {
  console.error("Usage: pnpm set-password <username> [--admin | --reset-2fa]");
  process.exit(1);
}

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

const cfg = loadConfig();
if (cfg.dbFile === ":memory:") {
  console.error("OUTPOST_DB is :memory:; nothing to change.");
  process.exit(1);
}
if (flag === "--reset-2fa") {
  new Database(cfg.dbFile).close(); // migrates the file
  const db = new DatabaseSync(cfg.dbFile);
  const res = db
    .prepare("UPDATE users SET totp_secret = NULL, totp_last_step = NULL, recovery_codes = '[]', updated_at = ? WHERE username = ?")
    .run(new Date().toISOString(), username);
  db.close();
  if (res.changes === 0) {
    console.error(`No user named ${username}.`);
    process.exit(1);
  }
  console.log(`Two-factor sign-in is off for ${username}. They can sign in with the password and set it up again.`);
  process.exit(0);
}
const first = await read(`New password for ${username} (12+ characters): `);
const second = await read("Repeat it: ");
if (first !== second) {
  console.error("The passwords do not match.");
  process.exit(1);
}
let hash;
try {
  hash = await hashPassword(first);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

new Database(cfg.dbFile).close(); // creates or migrates the file
const db = new DatabaseSync(cfg.dbFile);
const now = new Date().toISOString();
const existing = db.prepare("SELECT id, role FROM users WHERE username = ?").get(username);
if (existing) {
  const role = flag ? "admin" : existing.role;
  db.prepare("UPDATE users SET password_hash = ?, role = ?, disabled = CASE WHEN ? THEN 0 ELSE disabled END, updated_at = ? WHERE id = ?")
    .run(hash, role, flag ? 1 : 0, now, existing.id);
  console.log(`Password changed for ${username}${flag ? " (now an active admin)" : ""}. Restart Outpost to end their open sessions.`);
} else {
  db.prepare("INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
    .run(username, hash, flag ? "admin" : "user", now, now);
  console.log(`Created ${flag ? "admin" : "user"} ${username}.`);
}
db.close();
