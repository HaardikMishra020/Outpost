/**
 * Append-only audit log: every login, instruction, AI answer, approval and tool result.
 * JSON lines via pino, in a file outside the agent's allowed folder (checked in config).
 */
import fs from "node:fs";
import path from "node:path";
import { Inject, Injectable, type OnModuleDestroy } from "@nestjs/common";
import { pino, type Logger } from "pino";
import { CONFIG, type ServerConfig } from "../config.js";

@Injectable()
export class AuditService implements OnModuleDestroy {
  private readonly log: Logger;
  private readonly dest: ReturnType<typeof pino.destination>;

  constructor(@Inject(CONFIG) cfg: ServerConfig) {
    fs.mkdirSync(path.dirname(cfg.auditLog), { recursive: true });
    this.dest = pino.destination({ dest: cfg.auditLog, append: true, sync: true });
    this.log = pino({ base: undefined, timestamp: pino.stdTimeFunctions.isoTime, messageKey: "type" }, this.dest);
  }

  record(type: string, fields: Record<string, unknown> = {}) {
    this.log.info(fields, type);
  }

  onModuleDestroy() {
    this.dest.flushSync();
  }
}
