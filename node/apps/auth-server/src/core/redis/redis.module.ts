import { Global, Module } from "@nestjs/common";
import { GuardianThrottlerStorage } from "./redis-throttler.storage";
import { RedisService } from "./redis.service";

@Global()
@Module({
  providers: [RedisService, GuardianThrottlerStorage],
  exports: [RedisService, GuardianThrottlerStorage],
})
export class RedisModule {}
