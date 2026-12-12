import { Module } from "@nestjs/common";
import { DiscoveryModule } from "../modules/discovery/discovery.module";
import { HealthModule } from "../modules/health/health.module";
import { OAuthModule } from "../modules/oauth/oauth.module";
import { SigningKeysModule } from "../modules/signing-keys/signing-keys.module";
import { AccountController } from "./account.controller";
import { DiscoveryController } from "./discovery.controller";
import { FederationController } from "./federation.controller";
import { HealthController } from "./health.controller";
import { InteractionController } from "./interaction.controller";
import { JwksController } from "./jwks.controller";
import { OAuthController } from "./oauth.controller";
import { SessionController } from "./session.controller";
import { TenantBrandingController } from "./tenant-branding.controller";
import { UserinfoController } from "./userinfo.controller";

@Module({
  imports: [DiscoveryModule, HealthModule, SigningKeysModule, OAuthModule],
  controllers: [
    DiscoveryController,
    JwksController,
    HealthController,
    OAuthController,
    UserinfoController,
    InteractionController,
    TenantBrandingController,
    SessionController,
    AccountController,
    FederationController,
  ],
})
export class ApiModule {}
