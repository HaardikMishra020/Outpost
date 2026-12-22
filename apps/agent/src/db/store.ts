/** The agent's database: the changes it made, for undo. */
import type { OnModuleDestroy } from "@nestjs/common";
import type { AgentConfig } from "../config.js";
import { ChangesRepo } from "./changes.js";
import { Database } from "./database.js";

export class AgentStore implements OnModuleDestroy {
  readonly changes: ChangesRepo;

  constructor(readonly database: Database) {
    this.changes = new ChangesRepo(database);
  }

  static open(cfg: Pick<AgentConfig, "dbFile">) {
    return new AgentStore(new Database(cfg.dbFile));
  }

  onModuleDestroy() {
    this.database.close();
  }
}
