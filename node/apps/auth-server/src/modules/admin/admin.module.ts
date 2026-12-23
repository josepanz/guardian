import { Module } from "@nestjs/common";
import { ApiClientsModule } from "../api-clients/api-clients.module";
import { AttributesModule } from "../attributes/attributes.module";
import { AuthzModule } from "../authz/authz.module";
import { OAuthModule } from "../oauth/oauth.module";
import { OutboundModule } from "../outbound/outbound.module";
import { MasterKeysModule } from "../master-keys/master-keys.module";
import { EmailRulesModule } from "../email-rules/email-rules.module";
import { JitModule } from "../jit/jit.module";
import { MaintenanceModule } from "../maintenance/maintenance.module";
import { SigningKeysModule } from "../signing-keys/signing-keys.module";
import { AdminMaintenanceService } from "./admin-maintenance.service";
import { AdminMapRulesService } from "./admin-map-rules.service";
import { AdminOAuthClientsService } from "./admin-oauth-clients.service";
import { AdminSigningKeysService } from "./admin-signing-keys.service";
import { AdminResourcesService } from "./admin-resources.service";
import { AdminLegalService } from "./admin-legal.service";
import { AdminTrustedIssuersService } from "./admin-trusted-issuers.service";
import { AdminWebhookDeliveriesService } from "./admin-webhook-deliveries.service";
import { AdminWebhooksService } from "./admin-webhooks.service";
import { AdminMasterKeysService } from "./admin-master-keys.service";
import { AdminApiClientsService } from "./admin-api-clients.service";
import { AdminClientProfilesService } from "./admin-client-profiles.service";
import { AdminConsumersService, AdminM2mSourcesService } from "./admin-consumers.service";
import { AdminNotificationProvidersService } from "./admin-notification-providers.service";
import { AdminPlatformService } from "./admin-platform.service";
import { AdminMembershipsService } from "./admin-memberships.service";
import { AdminRolesService } from "./admin-roles.service";
import { AdminSourcesService } from "./admin-sources.service";
import { AdminVisibilityService } from "./admin-visibility.service";
import { AdminTenantsService } from "./admin-tenants.service";
import { AdminUsersImportService } from "./admin-users-import.service";
import { AdminUsersService } from "./admin-users.service";
import { MakerCheckerService } from "./maker-checker.service";

const SERVICES = [
  MakerCheckerService,
  AdminTenantsService,
  AdminUsersService,
  AdminUsersImportService,
  AdminRolesService,
  AdminMembershipsService,
  AdminSourcesService,
  AdminConsumersService,
  AdminM2mSourcesService,
  AdminClientProfilesService,
  AdminApiClientsService,
  AdminPlatformService,
  AdminMasterKeysService,
  AdminNotificationProvidersService,
  AdminVisibilityService,
  AdminOAuthClientsService,
  AdminTrustedIssuersService,
  AdminResourcesService,
  AdminLegalService,
  AdminWebhooksService,
  AdminWebhookDeliveriesService,
  AdminMapRulesService,
  AdminSigningKeysService,
  AdminMaintenanceService,
];

@Module({
  imports: [
    AuthzModule,
    AttributesModule,
    OAuthModule,
    OutboundModule,
    ApiClientsModule,
    MasterKeysModule,
    SigningKeysModule,
    MaintenanceModule,
    JitModule,
    EmailRulesModule,
  ],
  providers: SERVICES,
  exports: SERVICES,
})
export class AdminModule {}
