// Servicios de configuración operativa armados a mano para los unit tests (sin Nest): misma lógica
// que en producción, sobre el `FakePrisma` y sin Redis (caché en memoria).
import type { AppConfig } from "../../src/core/config";
import { RedisService } from "../../src/core/redis/redis.service";
import type { AuditService } from "../../src/modules/audit/audit.service";
import { LoginPolicyService } from "../../src/modules/login-policy/login-policy.service";
import { ConfigCacheService } from "../../src/modules/platform-settings/config-cache.service";
import { PlatformSettingsService } from "../../src/modules/platform-settings/platform-settings.service";
import type { FakePrisma } from "./fake-prisma";
import type { FakeClock } from "./harness";

export function makeLoginPolicy(
  prisma: FakePrisma,
  config: AppConfig,
  clock: FakeClock,
): { policy: LoginPolicyService; cache: ConfigCacheService; platform: PlatformSettingsService } {
  const cache = new ConfigCacheService(new RedisService(config), clock);
  const platform = new PlatformSettingsService(prisma.asPrisma(), cache);
  const audit = { recordSafe: () => Promise.resolve() } as unknown as AuditService;
  const policy = new LoginPolicyService(config, prisma.asPrisma(), cache, platform, audit);
  return { policy, cache, platform };
}
