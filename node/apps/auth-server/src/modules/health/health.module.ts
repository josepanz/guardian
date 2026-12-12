import { Module } from "@nestjs/common";
import { SigningKeysModule } from "../signing-keys/signing-keys.module";
import { HealthService } from "./health.service";

@Module({ imports: [SigningKeysModule], providers: [HealthService], exports: [HealthService] })
export class HealthModule {}
