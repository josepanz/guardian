import { Module } from "@nestjs/common";
import { ExternalUserResolver } from "./external-user-resolver.service";

@Module({ providers: [ExternalUserResolver], exports: [ExternalUserResolver] })
export class JitModule {}
