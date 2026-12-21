import { Module } from "@nestjs/common";
import { ResourceClaimsService } from "./resource-claims.service";

@Module({ providers: [ResourceClaimsService], exports: [ResourceClaimsService] })
export class ResourcesModule {}
