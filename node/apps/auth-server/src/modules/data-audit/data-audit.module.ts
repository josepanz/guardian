import { Module } from "@nestjs/common";
import { DataAuditAnchorScheduler } from "./data-audit-anchor.scheduler";
import { DataAuditService } from "./data-audit.service";

@Module({
  providers: [DataAuditService, DataAuditAnchorScheduler],
  exports: [DataAuditService, DataAuditAnchorScheduler],
})
export class DataAuditModule {}
