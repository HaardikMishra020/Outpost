/** The agent's database: the changes it made, for undo, and the passkeys it trusts. */
import type { OnModuleDestroy } from "@nestjs/common";
import type { AgentConfig } from "../config.js";
import { ChangesRepo } from "./changes.js";
import { Database } from "./database.js";
import { PasskeysRepo } from "./passkeys.js";
import { RulesRepo } from "./rules.js";

export class AgentStore implements OnModuleDestroy {
  readonly changes: ChangesRepo;
  readonly passkeys: PasskeysRepo;
  readonly rules: RulesRepo;

  constructor(readonly database: Database) {
    this.changes = new ChangesRepo(database);
    this.passkeys = new PasskeysRepo(database);
    this.rules = new RulesRepo(database);
  }

  static open(cfg: Pick<AgentConfig, "dbFile">) {
    return new AgentStore(new Database(cfg.dbFile));
  }

  onModuleDestroy() {
    this.database.close();
  }
}
