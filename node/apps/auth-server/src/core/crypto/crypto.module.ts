import { Global, Module } from "@nestjs/common";
import { ClockService } from "./clock.service";
import { KeyRingService } from "./key-ring.service";

@Global()
@Module({ providers: [ClockService, KeyRingService], exports: [ClockService, KeyRingService] })
export class CryptoModule {}
