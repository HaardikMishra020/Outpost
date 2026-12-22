/**
 * The Outpost agent: runs on the server whose files it changes, connects out
 * to the central gateway and listens on no port.
 */
import "reflect-metadata";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AgentModule } from "./agent.module.js";
import { loadConfig } from "./config.js";

async function bootstrap() {
  const cfg = loadConfig();
  const app = await NestFactory.createApplicationContext(AgentModule.forConfig(cfg), { logger: ["log", "warn", "error"] });
  app.enableShutdownHooks();
  new Logger("Outpost agent").log(`Started; connecting to ${cfg.gatewayLink}`);
}

bootstrap().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
