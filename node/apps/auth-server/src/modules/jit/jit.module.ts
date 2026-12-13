import { Module } from "@nestjs/common";
import { ExternalUserResolver } from "./external-user-resolver.service";
import { IdentityMappingService } from "./identity-mapping.service";

@Module({
  providers: [ExternalUserResolver, IdentityMappingService],
  exports: [ExternalUserResolver, IdentityMappingService],
})
export class JitModule {}
