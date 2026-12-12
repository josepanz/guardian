import { Module } from "@nestjs/common";
import { SigningKeysModule } from "../signing-keys/signing-keys.module";
import { DiscoveryService } from "./discovery.service";

@Module({
  imports: [SigningKeysModule],
  providers: [DiscoveryService],
  exports: [DiscoveryService],
})
export class DiscoveryModule {}
