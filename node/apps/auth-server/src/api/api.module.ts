import { Module } from "@nestjs/common";
import { DiscoveryModule } from "../modules/discovery/discovery.module";
import { HealthModule } from "../modules/health/health.module";
import { SigningKeysModule } from "../modules/signing-keys/signing-keys.module";
import { DiscoveryController } from "./discovery.controller";
import { HealthController } from "./health.controller";
import { JwksController } from "./jwks.controller";

@Module({
  imports: [DiscoveryModule, HealthModule, SigningKeysModule],
  controllers: [DiscoveryController, JwksController, HealthController],
})
export class ApiModule {}
