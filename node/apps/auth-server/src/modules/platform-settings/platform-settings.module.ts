import { Global, Module } from "@nestjs/common";
import { ConfigCacheService } from "./config-cache.service";
import { PlatformSettingsService } from "./platform-settings.service";

@Global()
@Module({
  providers: [ConfigCacheService, PlatformSettingsService],
  exports: [ConfigCacheService, PlatformSettingsService],
})
export class PlatformSettingsModule {}
