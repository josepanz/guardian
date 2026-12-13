import { Module } from "@nestjs/common";
import { ApiClientsModule } from "../api-clients/api-clients.module";
import { AuthzModule } from "../authz/authz.module";
import { OAuthModule } from "../oauth/oauth.module";
import { OutboundModule } from "../outbound/outbound.module";
import { MasterKeysModule } from "../master-keys/master-keys.module";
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
import { AdminUsersService } from "./admin-users.service";
import { MakerCheckerService } from "./maker-checker.service";

const SERVICES = [
  MakerCheckerService,
  AdminTenantsService,
  AdminUsersService,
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
];

@Module({
  imports: [AuthzModule, OAuthModule, OutboundModule, ApiClientsModule, MasterKeysModule],
  providers: SERVICES,
  exports: SERVICES,
})
export class AdminModule {}
