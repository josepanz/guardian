import { Module } from "@nestjs/common";
import { AuthzModule } from "../authz/authz.module";
import { OAuthModule } from "../oauth/oauth.module";
import { OutboundModule } from "../outbound/outbound.module";
import { AdminMembershipsService } from "./admin-memberships.service";
import { AdminRolesService } from "./admin-roles.service";
import { AdminSourcesService } from "./admin-sources.service";
import { AdminTenantsService } from "./admin-tenants.service";
import { AdminUsersService } from "./admin-users.service";
import { MakerCheckerService } from "./maker-checker.service";

@Module({
  imports: [AuthzModule, OAuthModule, OutboundModule],
  providers: [
    MakerCheckerService,
    AdminTenantsService,
    AdminUsersService,
    AdminRolesService,
    AdminMembershipsService,
    AdminSourcesService,
  ],
  exports: [
    MakerCheckerService,
    AdminTenantsService,
    AdminUsersService,
    AdminRolesService,
    AdminMembershipsService,
    AdminSourcesService,
  ],
})
export class AdminModule {}
