import { Module } from "@nestjs/common";
import { PurgeScheduler } from "./purge.scheduler";
import { PurgeService } from "./purge.service";

@Module({ providers: [PurgeService, PurgeScheduler], exports: [PurgeService, PurgeScheduler] })
export class MaintenanceModule {}
