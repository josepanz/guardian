// Rotación automática de claves. Patrón: job periódico idempotente con @nestjs/schedule — cada pod
// comprueba cada `SIGNING_ROTATION_CHECK_SECONDS`; el advisory lock (un id propio, ver
// core/prisma/advisory-locks.ts) y la comprobación "¿vence?" bajo lock hacen que rote solo uno.
// Apagarla (SIGNING_ROTATION_ENABLED=false) es un kill-switch permitido, con warning al arrancar.
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { SchedulerRegistry } from "@nestjs/schedule";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { SigningKeysService } from "./signing-keys.service";

const JOB_NAME = "signing-key-rotation";

@Injectable()
export class SigningKeyRotationScheduler implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SigningKeyRotationScheduler.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly registry: SchedulerRegistry,
    private readonly signingKeys: SigningKeysService,
  ) {}

  onModuleInit(): void {
    if (!this.config.signing.rotationEnabled) return;
    const timer = setInterval(
      () => void this.tick(),
      this.config.signing.rotationCheckSeconds * 1000,
    );
    timer.unref(); // no mantiene vivo el proceso
    this.registry.addInterval(JOB_NAME, timer);
  }

  onModuleDestroy(): void {
    if (this.registry.doesExist("interval", JOB_NAME)) this.registry.deleteInterval(JOB_NAME);
  }

  /** Un ciclo del job; público para poder dispararlo desde un CronJob de K8s o desde tests. */
  async tick(): Promise<void> {
    try {
      const outcome = await this.signingKeys.rotateIfDue();
      if (outcome === "rotated" || outcome === "created" || outcome === "pre-published") {
        this.logger.log(`Rotación de claves de firma: ${outcome}`);
      }
    } catch {
      this.logger.error("Falló la rotación de claves de firma; se reintenta en el próximo ciclo");
    }
  }
}
