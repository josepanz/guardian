import { Module } from "@nestjs/common";
import { AttributesModule } from "../attributes/attributes.module";
import { ExternalUserResolver } from "./external-user-resolver.service";
import { IdentityMappingService } from "./identity-mapping.service";

@Module({
  imports: [AttributesModule],
  providers: [ExternalUserResolver, IdentityMappingService],
  exports: [ExternalUserResolver, IdentityMappingService],
})
export class JitModule {}
