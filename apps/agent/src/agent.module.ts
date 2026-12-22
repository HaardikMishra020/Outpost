import { Module, type DynamicModule } from "@nestjs/common";
import { AiStatusService } from "./ai-status.service.js";
import { AuditService } from "./audit.service.js";
import { CONFIG, type AgentConfig } from "./config.js";
import { AgentStore } from "./db/store.js";
import { LinkService } from "./link.service.js";
import { SnapshotsService } from "./snapshots.service.js";
import { PasskeysService } from "./passkeys.service.js";
import { RulesService } from "./rules.service.js";
import { TasksService } from "./tasks.service.js";
import { WorkspacesService } from "./workspaces.service.js";

@Module({})
export class AgentModule {
  static forConfig(cfg: AgentConfig): DynamicModule {
    return {
      module: AgentModule,
      providers: [
        { provide: CONFIG, useValue: cfg },
        { provide: AgentStore, useFactory: () => AgentStore.open(cfg) },
        AuditService,
        WorkspacesService,
        SnapshotsService,
        AiStatusService,
        PasskeysService,
        RulesService,
        TasksService,
        LinkService,
      ],
    };
  }
}
