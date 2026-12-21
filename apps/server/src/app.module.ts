import { Module, type DynamicModule } from "@nestjs/common";
import { AgentService } from "./agent/agent.service.js";
import { GatewayStatusService } from "./agent/gateway-status.service.js";
import { AuditService } from "./audit/audit.service.js";
import { AuthController } from "./auth/auth.controller.js";
import { AuthService } from "./auth/auth.service.js";
import { CONFIG, type ServerConfig } from "./config.js";
import { WsServer } from "./ws/ws.server.js";

@Module({})
export class AppModule {
  static forConfig(cfg: ServerConfig): DynamicModule {
    return {
      module: AppModule,
      controllers: [AuthController],
      providers: [
        { provide: CONFIG, useValue: cfg },
        {
          provide: AuthService,
          useFactory: () =>
            new AuthService({ username: cfg.username, passwordHash: cfg.passwordHash, sessionHours: cfg.sessionHours }),
        },
        AuditService,
        AgentService,
        GatewayStatusService,
        WsServer,
      ],
    };
  }
}
