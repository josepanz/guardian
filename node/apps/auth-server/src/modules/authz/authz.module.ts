// Módulo de autorización: guard global anti-BFLA y servicio RBAC/ABAC. El guard se registra como
// APP_GUARD (se evalúa en TODAS las rutas, después del throttling).
import { Module } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import { ApiClientsModule } from "../api-clients/api-clients.module";
import { OAuthModule } from "../oauth/oauth.module";
import { AuthorizationService } from "./authorization.service";
import { PermissionsGuard } from "./permissions.guard";

@Module({
  imports: [OAuthModule, ApiClientsModule],
  providers: [AuthorizationService, { provide: APP_GUARD, useClass: PermissionsGuard }],
  exports: [AuthorizationService],
})
export class AuthzModule {}
