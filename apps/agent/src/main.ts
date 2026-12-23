/**
 * The Outpost agent: runs on the server whose files it changes, connects out
 * to the central gateway and listens on no port.
 *
 *   node dist/main.js               run
 *   node dist/main.js enrol <code>  enrol with a code from the admin page, then run normally
 *   node dist/main.js passkey-code <username>   a one-time code to add a passkey for approvals
 *   node dist/main.js passkeys [remove <id>]    the passkeys this server trusts
 */
import "reflect-metadata";
import path from "node:path";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AgentModule } from "./agent.module.js";
import { loadConfig } from "./config.js";
import { AuditService } from "./audit.service.js";
import { AgentStore } from "./db/store.js";
import { logToFile } from "./log-file.js";
import { certExpiry, enrol, loadIdentity, saveIdentity } from "./identity.js";

/** How people run these commands here: "pnpm" in a checkout, the outpost-agent helper on a server. */
const CLI = process.env.OUTPOST_CLI === "outpost-agent" ? (process.platform === "win32" ? "outpost-agent" : "sudo outpost-agent") : "pnpm";

async function enrolCommand(args: string[]) {
  const cfg = loadConfig();
  const code = args.find((a) => !a.startsWith("--"));
  if (!code) throw new Error(`Usage: ${CLI} enrol <code>  (the code from the gateway's admin page, Servers card)`);
  const existing = loadIdentity(cfg.identityDir);
  if (existing && !args.includes("--replace")) {
    throw new Error(`Already enrolled as "${existing.name}". To enrol again (e.g. after it was revoked), add --replace.`);
  }
  const id = await enrol(code);
  saveIdentity(cfg.identityDir, id);
  console.log(`Enrolled as "${id.name}" with ${id.url}. Certificate valid until ${certExpiry(id).toISOString().slice(0, 10)}.`);
  console.log("Start (or restart) the agent to connect.");
}

/** Run on the server, so only someone with access to it can let a new passkey approve changes. */
function passkeyCode(args: string[]) {
  const cfg = loadConfig();
  const user = args[0]?.trim();
  if (!user || !/^[A-Za-z0-9._-]{2,40}$/.test(user)) throw new Error(`Usage: ${CLI} passkey-code <username>  (the Outpost user who will add the passkey)`);
  const store = AgentStore.open(cfg);
  try {
    const code = store.passkeys.createCode(user, cfg.pairMinutes);
    new AuditService(cfg).record("passkey_code_created", { user, minutes: cfg.pairMinutes });
    console.log(`One-time code for ${user}: ${code}`);
    console.log(`On the Account page, choose "Add a passkey" and type it in within ${cfg.pairMinutes} minutes. It works once.`);
    if (!cfg.signedApprovals) console.log("Note: approvals here are a click (OUTPOST_SIGNED_APPROVALS=off): the passkey is used only once that is set to required.");
  } finally {
    store.database.close();
  }
}

function passkeysCommand(args: string[]) {
  const cfg = loadConfig();
  const store = AgentStore.open(cfg);
  try {
    if (args[0] === "remove") {
      const key = args[1] ? store.passkeys.byId(args[1]) : null;
      if (!key) throw new Error(`Usage: ${CLI} passkeys remove <id>  (ids from: ${CLI} passkeys)`);
      store.passkeys.remove(key.id);
      new AuditService(cfg).record("passkey_removed", { user: key.username, passkey: key.id, name: key.name, by: "command line" });
      console.log(`Removed "${key.name}" (${key.username}).`);
      return;
    }
    const all = store.passkeys.list();
    if (!all.length) return console.log(`No passkeys yet. Make a code with: ${CLI} passkey-code <username>`);
    for (const k of all) console.log(`${k.username}\t${k.name}\tadded ${k.createdAt.slice(0, 10)}\tlast used ${k.lastUsed?.slice(0, 10) ?? "never"}\t${k.id}`);
  } finally {
    store.database.close();
  }
}

async function bootstrap() {
  // Where no service manager keeps the output (Windows, macOS).
  if (process.env.OUTPOST_LOG_FILE) logToFile(process.env.OUTPOST_LOG_FILE);
  const cfg = loadConfig();
  // Servers hold no AI key: the Outpost gateway calls the AI. One left over from an older install is never used,
  // and no program the agent starts (MCP servers, commands) inherits it.
  delete process.env.AI_GATEWAY_KEY;
  const app = await NestFactory.createApplicationContext(AgentModule.forConfig(cfg), { logger: ["log", "warn", "error"] });
  app.enableShutdownHooks();
  const logger = new Logger("Outpost agent");
  if (cfg.staleAiKey) logger.warn("AI_GATEWAY_KEY is set here but not used: the Outpost gateway calls the AI with its own key. Remove it from this server's settings.");
  logger.log("Started.");
}

// The git that came with the bundle (Windows), for undo and for commands. One installed on the server goes first.
if (process.env.OUTPOST_GIT_DIR) process.env.PATH = `${process.env.PATH ?? ""}${path.delimiter}${process.env.OUTPOST_GIT_DIR}`;

const [cmd, ...rest] = process.argv.slice(2);
const commands: Record<string, (args: string[]) => unknown> = { enrol: enrolCommand, "passkey-code": passkeyCode, passkeys: passkeysCommand };
Promise.resolve()
  .then(() => (cmd && commands[cmd] ? commands[cmd]!(rest) : bootstrap()))
  .catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
