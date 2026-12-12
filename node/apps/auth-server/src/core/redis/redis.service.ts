// Redis OPCIONAL. Patrón: null object con fallback explícito — sin `REDIS_URL` el servicio expone
// `client = undefined` y los consumidores usan memoria por pod; el warning se emite al arrancar
// (el rate limit deja de ser consistente entre réplicas). Con URL, falla cerrado si no conecta.
import { Inject, Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { Redis } from "ioredis";
import { APP_CONFIG, type AppConfig } from "../config";

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  readonly client: Redis | undefined;

  constructor(@Inject(APP_CONFIG) config: AppConfig) {
    if (config.redisUrl === undefined) {
      this.logger.warn("Redis no configurado: se usa memoria por pod (sin estado compartido)");
      this.client = undefined;
      return;
    }
    this.client = new Redis(config.redisUrl, {
      maxRetriesPerRequest: 2,
      connectTimeout: 5000,
      enableOfflineQueue: false,
    });
    // Un error de conexión no debe tumbar el proceso: se refleja en /health/ready.
    this.client.on("error", () => this.logger.error("Error de conexión con Redis"));
  }

  get shared(): boolean {
    return this.client !== undefined;
  }

  /** `true` si Redis responde (o si no está configurado: no es una dependencia crítica). */
  async ping(): Promise<boolean> {
    if (this.client === undefined) return true;
    try {
      return (await this.client.ping()) === "PONG";
    } catch {
      return false;
    }
  }

  async onModuleDestroy(): Promise<void> {
    this.client?.disconnect();
  }
}
