import { Module } from "@nestjs/common";
import { MasterKeySyncService } from "./master-key-sync.service";

@Module({ providers: [MasterKeySyncService] })
export class MasterKeysModule {}
