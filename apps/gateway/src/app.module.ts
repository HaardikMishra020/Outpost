import { Module, type DynamicModule } from "@nestjs/common";
import { AdminController } from "./admin/admin.controller.js";
import { AgentService } from "./agent/agent.service.js";
import { ConversationsController } from "./agent/conversations.controller.js";
import { ConversationsService } from "./agent/conversations.service.js";
import { AgentLinkService } from "./agent/agent-link.service.js";
import { CaService } from "./link/ca.service.js";
import { PasskeysController } from "./passkeys/passkeys.controller.js";
import { AuditService } from "./audit/audit.service.js";
import { AuthController } from "./auth/auth.controller.js";
import { AuthService } from "./auth/auth.service.js";
import { CONFIG, type ServerConfig } from "./config.js";
import { Store } from "./db/store.js";
import { FilesController } from "./workspaces/files.controller.js";
import { WorkspacesService } from "./workspaces/workspaces.service.js";
import { WsServer } from "./ws/ws.server.js";

@Module({})
export class AppModule {
  static forConfig(cfg: ServerConfig): DynamicModule {
    return {
      module: AppModule,
      controllers: [AuthController, ConversationsController, AdminController, FilesController, PasskeysController],
      providers: [
        { provide: CONFIG, useValue: cfg },
        { provide: Store, useFactory: () => Store.open(cfg) },
        {
          provide: AuthService,
          useFactory: (store: Store) => new AuthService(store.users, { sessionHours: cfg.sessionHours }),
          inject: [Store],
        },
        AuditService,
        ConversationsService,
        WorkspacesService,
        AgentService,
        CaService,
        AgentLinkService,
        WsServer,
      ],
    };
  }
}
