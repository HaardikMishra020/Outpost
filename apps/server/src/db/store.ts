/** The database and its tables, as one injectable. */
import { Logger, type OnModuleDestroy } from "@nestjs/common";
import type { ModelName } from "@outpost/shared";
import type { ServerConfig } from "../config.js";
import { ChangesRepo } from "./changes.js";
import { ConversationsRepo } from "./conversations.js";
import { Database } from "./database.js";
import { SettingsRepo } from "./settings.js";
import { UsersRepo } from "./users.js";
import { WorkspacesRepo } from "./workspaces.js";

export class Store implements OnModuleDestroy {
  readonly users: UsersRepo;
  readonly conversations: ConversationsRepo;
  readonly settings: SettingsRepo;
  readonly workspaces: WorkspacesRepo;
  readonly changes: ChangesRepo;

  constructor(readonly database: Database, limits: { configModel: ModelName; maxRetentionDays: number }) {
    this.users = new UsersRepo(database);
    this.conversations = new ConversationsRepo(database);
    this.settings = new SettingsRepo(database, limits);
    this.workspaces = new WorkspacesRepo(database);
    this.changes = new ChangesRepo(database);
  }

  static open(cfg: Pick<ServerConfig, "dbFile" | "model" | "maxRetentionDays" | "firstAdmin">): Store {
    const store = new Store(new Database(cfg.dbFile), { configModel: cfg.model, maxRetentionDays: cfg.maxRetentionDays });
    store.seedFirstAdmin(cfg.firstAdmin);
    return store;
  }

  /**
   * The very first start: create the admin from OUTPOST_USERNAME / OUTPOST_PASSWORD_HASH.
   * Once any user exists those settings are ignored; users are managed in the admin page
   * (or with `pnpm set-password` on the server).
   */
  seedFirstAdmin(first: ServerConfig["firstAdmin"]) {
    if (this.users.count() > 0) return;
    if (!first) {
      throw new Error(
        "No users yet. Set OUTPOST_USERNAME and OUTPOST_PASSWORD_HASH (pnpm hash-password) in .env to create the first admin.",
      );
    }
    this.users.create(first.username, first.passwordHash, "admin");
    new Logger("Store").log(`Created the first admin "${first.username}" from .env.`);
  }

  onModuleDestroy() {
    this.database.close();
  }
}
