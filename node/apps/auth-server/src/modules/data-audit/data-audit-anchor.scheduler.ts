// Disparador periódico del anclaje de la auditoría de datos. Patrón: igual que la purga —
// intervalo con @nestjs/schedule, idempotente y bajo advisory lock en `DataAuditService.anchor()`.
// `tick()` es público para un CronJob (`maintenance.js data-audit-anchor`) o los tests.
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { SchedulerRegistry } from "@nestjs/schedule";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { DataAuditService } from "./data-audit.service";

const JOB_NAME = "data-audit-anchor";

@Injectable()
export class DataAuditAnchorScheduler implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DataAuditAnchorScheduler.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: SchedulerRegistry,
    private readonly dataAudit: DataAuditService,
  ) {}

  onModuleInit(): void {
    if (!this.config.dataAudit.anchorEnabled) return;
    const timer = setInterval(
      () => void this.tick(),
      this.config.dataAudit.anchorIntervalSeconds * 1000,
    );
    timer.unref();
    this.registry.addInterval(JOB_NAME, timer);
  }

  onModuleDestroy(): void {
    if (this.registry.doesExist("interval", JOB_NAME)) this.registry.deleteInterval(JOB_NAME);
  }

  async tick(): Promise<boolean> {
    try {
      return await this.dataAudit.anchor();
    } catch {
      this.logger.error(
        "Falló el anclaje de la auditoría de datos; se reintenta en el próximo ciclo",
      );
      return false;
    }
  }
}
