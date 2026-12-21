// Composición raíz. Capas: api -> modules -> core, más common. Throttling global como APP_GUARD
// (el almacén es Redis si hay GUARDIAN_REDIS_URL; si no, memoria por pod con warning al arrancar).
import { Module } from "@nestjs/common";
import { APP_FILTER, APP_GUARD } from "@nestjs/core";
import { ThrottlerGuard, ThrottlerModule } from "@nestjs/throttler";
import { ApiModule } from "./api/api.module";
import { AllExceptionsFilter } from "./common/filters/all-exceptions.filter";
import { APP_CONFIG, type AppConfig, ConfigModule } from "./core/config";
import { CryptoModule } from "./core/crypto/crypto.module";
import { PrismaModule } from "./core/prisma/prisma.module";
import { GuardianThrottlerStorage } from "./core/redis/redis-throttler.storage";
import { RedisModule } from "./core/redis/redis.module";
import { AuditModule } from "./modules/audit/audit.module";
import { DataAuditModule } from "./modules/data-audit/data-audit.module";
import { AuthzModule } from "./modules/authz/authz.module";
import { LoginPolicyModule } from "./modules/login-policy/login-policy.module";
import { MaintenanceModule } from "./modules/maintenance/maintenance.module";
import { MasterKeysModule } from "./modules/master-keys/master-keys.module";
import { NotificationsModule } from "./modules/notifications/notifications.module";
import { PlatformSettingsModule } from "./modules/platform-settings/platform-settings.module";
import { WebhookOutboxModule } from "./modules/webhooks/webhook-outbox.module";
import { WebhooksModule } from "./modules/webhooks/webhooks.module";

@Module({
  imports: [
    ConfigModule,
    PrismaModule,
    RedisModule,
    CryptoModule,
    ThrottlerModule.forRootAsync({
      inject: [APP_CONFIG, GuardianThrottlerStorage],
      useFactory: (config: AppConfig, storage: GuardianThrottlerStorage) => ({
        throttlers: [{ ttl: config.throttle.ttlSeconds * 1000, limit: config.throttle.limit }],
        storage,
      }),
    }),
    AuditModule,
    PlatformSettingsModule,
    LoginPolicyModule,
    NotificationsModule,
    MasterKeysModule,
    MaintenanceModule,
    WebhookOutboxModule,
    WebhooksModule,
    DataAuditModule,
    AuthzModule,
    ApiModule,
  ],
  providers: [
    { provide: APP_GUARD, useClass: ThrottlerGuard },
    { provide: APP_FILTER, useClass: AllExceptionsFilter },
  ],
})
export class AppModule {}
