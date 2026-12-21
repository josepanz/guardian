// Disparador periódico del despachador. Patrón: igual que la purga — intervalo de @nestjs/schedule,
// `tick()` público (tests, CronJob) y kill-switch `WEBHOOKS_DISPATCH_ENABLED=false`. Un ciclo en
// curso no se solapa con el siguiente en el mismo proceso; entre réplicas lo resuelve el lease.
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { SchedulerRegistry } from "@nestjs/schedule";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { WebhookDispatcherService } from "./webhook-dispatcher.service";

const JOB_NAME = "webhook-dispatch";

@Injectable()
export class WebhookDispatchScheduler implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(WebhookDispatchScheduler.name);
  private running = false;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: SchedulerRegistry,
    private readonly dispatcher: WebhookDispatcherService,
  ) {}

  onModuleInit(): void {
    if (!this.config.webhooks.dispatchEnabled) return;
    const timer = setInterval(() => void this.tick(), this.config.webhooks.dispatchIntervalMs);
    timer.unref();
    this.registry.addInterval(JOB_NAME, timer);
  }

  onModuleDestroy(): void {
    if (this.registry.doesExist("interval", JOB_NAME)) this.registry.deleteInterval(JOB_NAME);
  }

  async tick(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      await this.dispatcher.runOnce();
    } catch {
      this.logger.error("Falló un ciclo del despachador de webhooks; se reintenta en el próximo");
    } finally {
      this.running = false;
    }
  }
}
