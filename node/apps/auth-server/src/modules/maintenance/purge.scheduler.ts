// Disparador periódico de la purga. Patrón: igual que la rotación de claves — intervalo con
// @nestjs/schedule, idempotente y protegido por advisory lock en `PurgeService`. `tick()` es
// público para dispararlo desde un CronJob de K8s o desde tests. `PURGE_ENABLED=false` lo apaga
// (kill-switch permitido, con warning al arrancar).
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { SchedulerRegistry } from "@nestjs/schedule";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PurgeService } from "./purge.service";

const JOB_NAME = "expired-rows-purge";

@Injectable()
export class PurgeScheduler implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(PurgeScheduler.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: SchedulerRegistry,
    private readonly purge: PurgeService,
  ) {}

  onModuleInit(): void {
    if (!this.config.purge.enabled) return;
    const timer = setInterval(() => void this.tick(), this.config.purge.intervalSeconds * 1000);
    timer.unref(); // no mantiene vivo el proceso
    this.registry.addInterval(JOB_NAME, timer);
  }

  onModuleDestroy(): void {
    if (this.registry.doesExist("interval", JOB_NAME)) this.registry.deleteInterval(JOB_NAME);
  }

  async tick(): Promise<void> {
    try {
      await this.purge.run();
    } catch {
      this.logger.error("Falló la purga de filas vencidas; se reintenta en el próximo ciclo");
    }
  }
}
