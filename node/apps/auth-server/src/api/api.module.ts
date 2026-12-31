import { Module } from "@nestjs/common";
import { DiscoveryModule } from "../modules/discovery/discovery.module";
import { HealthModule } from "../modules/health/health.module";
import { OAuthModule } from "../modules/oauth/oauth.module";
import { SigningKeysModule } from "../modules/signing-keys/signing-keys.module";
import { CaptchaModule } from "../modules/captcha/captcha.module";
import { AttributesModule } from "../modules/attributes/attributes.module";
import { AdminModule } from "../modules/admin/admin.module";
import { ApiClientsModule } from "../modules/api-clients/api-clients.module";
import {
  AdminAuditController,
  AdminMasterKeysController,
  AdminNotificationsController,
} from "./admin/admin-platform.controller";
import { AdminNotificationProvidersController } from "./admin/admin-notification-providers.controller";
import { DataAuditModule } from "../modules/data-audit/data-audit.module";
import {
  AdminDataAuditController,
  AdminPlatformDataAuditController,
} from "./admin/admin-data-audit.controller";
import { AuthzModule } from "../modules/authz/authz.module";
import {
  AdminPlatformLoginPolicyController,
  AdminTenantLoginPolicyController,
} from "./admin/admin-login-policy.controller";
import { BffController } from "./bff.controller";
import { MeController } from "./me.controller";
import { AdminCaptchaController } from "./admin/admin-captcha.controller";
import { CaptchaController, TenantCaptchaController } from "./captcha.controller";
import { AccountController } from "./account.controller";
import { AdminApiClientsController } from "./admin/admin-api-clients.controller";
import { AdminResourcesController } from "./admin/admin-resources.controller";
import { AdminLegalController } from "./admin/admin-legal.controller";
import { AdminAttributesController } from "./admin/admin-attributes.controller";
import { AdminEmailRulesController } from "./admin/admin-email-rules.controller";
import { AdminEmailRulesFlowsController } from "./admin/admin-email-rules-flows.controller";
import { AdminMapRulesController } from "./admin/admin-map-rules.controller";
import { EmailRulesController } from "./email-rules.controller";
import { EmailRulesModule } from "../modules/email-rules/email-rules.module";
import { AdminOAuthClientsController } from "./admin/admin-oauth-clients.controller";
import {
  AdminMaintenanceController,
  AdminSigningKeysController,
} from "./admin/admin-platform-ops.controller";
import { AdminTrustedIssuersController } from "./admin/admin-trusted-issuers.controller";
import { AdminWebhooksController } from "./admin/admin-webhooks.controller";
import {
  AdminClientProfilesController,
  AdminConsumersController,
  AdminM2mSourcesController,
} from "./admin/admin-m2m.controller";
import { ClientController } from "./client.controller";
import { CredentialsController } from "./credentials.controller";
import {
  AdminSourcesController,
  AdminMakerCheckerController,
} from "./admin/admin-sources.controller";
import {
  AdminMembershipsController,
  AdminPermissionsController,
  AdminTenantsController,
} from "./admin/admin-tenants.controller";
import { AdminRolesController, AdminUsersController } from "./admin/admin-users.controller";
import { DiscoveryController } from "./discovery.controller";
import { FederationController } from "./federation.controller";
import { HealthController } from "./health.controller";
import { DeviceController } from "./device.controller";
import { InteractionController } from "./interaction.controller";
import { MfaInteractionController } from "./mfa-interaction.controller";
import { NativeLoginController } from "./native-login.controller";
import { NativeAttestationController } from "./native-attestation.controller";
import { NativeLoginModule } from "../modules/native-login/native-login.module";
import { JwksController } from "./jwks.controller";
import { OAuthController } from "./oauth.controller";
import { SessionController } from "./session.controller";
import { PlatformBrandingController, TenantBrandingController } from "./tenant-branding.controller";
import {
  AdminPlatformBrandingController,
  AdminTenantBrandingController,
} from "./admin/admin-branding.controller";
import { UserinfoController } from "./userinfo.controller";

@Module({
  imports: [
    DiscoveryModule,
    HealthModule,
    SigningKeysModule,
    OAuthModule,
    AdminModule,
    AttributesModule,
    ApiClientsModule,
    CaptchaModule,
    AuthzModule,
    DataAuditModule,
    EmailRulesModule,
    NativeLoginModule,
  ],
  controllers: [
    DiscoveryController,
    JwksController,
    HealthController,
    OAuthController,
    UserinfoController,
    InteractionController,
    DeviceController,
    MfaInteractionController,
    NativeLoginController,
    NativeAttestationController,
    TenantBrandingController,
    PlatformBrandingController,
    AdminTenantBrandingController,
    AdminPlatformBrandingController,
    SessionController,
    BffController,
    MeController,
    AccountController,
    FederationController,
    AdminTenantsController,
    AdminPermissionsController,
    AdminMembershipsController,
    AdminUsersController,
    AdminRolesController,
    AdminSourcesController,
    AdminMakerCheckerController,
    AdminConsumersController,
    AdminM2mSourcesController,
    AdminClientProfilesController,
    AdminApiClientsController,
    AdminOAuthClientsController,
    AdminTrustedIssuersController,
    AdminWebhooksController,
    AdminMapRulesController,
    AdminEmailRulesController,
    AdminResourcesController,
    AdminLegalController,
    AdminAttributesController,
    AdminEmailRulesFlowsController,
    AdminSigningKeysController,
    AdminMaintenanceController,
    AdminCaptchaController,
    AdminMasterKeysController,
    AdminNotificationProvidersController,
    AdminNotificationsController,
    AdminAuditController,
    AdminDataAuditController,
    AdminPlatformDataAuditController,
    AdminTenantLoginPolicyController,
    AdminPlatformLoginPolicyController,
    CaptchaController,
    TenantCaptchaController,
    ClientController,
    CredentialsController,
    EmailRulesController,
  ],
})
export class ApiModule {}
