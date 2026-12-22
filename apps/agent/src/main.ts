/**
 * The Outpost agent: runs on the server whose files it changes, connects out
 * to the central gateway and listens on no port.
 *
 *   node dist/main.js               run
 *   node dist/main.js enrol <code>  enrol with a code from the admin page, then run normally
 */
import "reflect-metadata";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AgentModule } from "./agent.module.js";
import { loadConfig } from "./config.js";
import { certExpiry, enrol, loadIdentity, saveIdentity } from "./identity.js";

async function enrolCommand(args: string[]) {
  const cfg = loadConfig();
  const code = args.find((a) => !a.startsWith("--"));
  if (!code) throw new Error("Usage: pnpm enrol <code>  (the code from the gateway's admin page, Servers card)");
  const existing = loadIdentity(cfg.identityDir);
  if (existing && !args.includes("--replace")) {
    throw new Error(`Already enrolled as "${existing.name}". To enrol again (e.g. after it was revoked), add --replace.`);
  }
  const id = await enrol(code);
  saveIdentity(cfg.identityDir, id);
  console.log(`Enrolled as "${id.name}" with ${id.url}. Certificate valid until ${certExpiry(id).toISOString().slice(0, 10)}.`);
  console.log("Start (or restart) the agent to connect.");
}

async function bootstrap() {
  const cfg = loadConfig();
  const app = await NestFactory.createApplicationContext(AgentModule.forConfig(cfg), { logger: ["log", "warn", "error"] });
  app.enableShutdownHooks();
  new Logger("Outpost agent").log("Started.");
}

const [cmd, ...rest] = process.argv.slice(2);
(cmd === "enrol" ? enrolCommand(rest) : bootstrap()).catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
