import { Module } from "@nestjs/common";
import { MasterKeyReencryptService } from "./reencrypt.service";
import { MasterKeySyncService } from "./master-key-sync.service";

@Module({
  providers: [MasterKeySyncService, MasterKeyReencryptService],
  exports: [MasterKeyReencryptService],
})
export class MasterKeysModule {}
