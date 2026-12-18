// Contadores de la escalada por volumen (`config.escalation`). Patrón: igual que `SiteRateLimiter` —
// ventana fija en Redis (compartida entre pods) y, sin Redis o si falla, memoria acotada por pod (con
// aviso). La clave lleva el id del sitio y el `ipH` (HMAC con fecha), NUNCA la IP. Sin IP no se cuenta.
//  - volumen: intentos (cada `issue`) de la IP en la ventana; `solve` y `redeem` solo lo leen;
//  - cupo de failover: usos de `providerFailed`/`unavailable` informados por el navegador.
import { Injectable, Logger } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { RedisService } from "../../core/redis/redis.service";
import type { EscalationConfig } from "./captcha.types";

const MEMORY_CAP = 100_000;

export type EscalationCounter = "vol" | "fo";

@Injectable()
export class EscalationService {
  private readonly logger = new Logger(EscalationService.name);
  private readonly memory = new Map<string, number>();
  private warnedFallback = false;

  constructor(
    private readonly redis: RedisService,
    private readonly clock: ClockService,
  ) {}

  private bucket(cfg: Pick<EscalationConfig, "windowSeconds">): number {
    return Math.floor(this.clock.nowSeconds() / cfg.windowSeconds);
  }

  private key(
    counter: EscalationCounter,
    siteId: string,
    ipH: string,
    cfg: Pick<EscalationConfig, "windowSeconds">,
  ): string {
    return `gdn:captcha:esc:${counter}:${siteId}:${ipH}:${String(cfg.windowSeconds)}:${String(this.bucket(cfg))}`;
  }

  /** Segundos que faltan para que la ventana fija termine (`Retry-After`). */
  retryAfterSeconds(cfg: Pick<EscalationConfig, "windowSeconds">): number {
    return cfg.windowSeconds - (this.clock.nowSeconds() % cfg.windowSeconds);
  }

  /** Suma uno al contador y devuelve su valor; `ipH` vacío (sin IP) no cuenta: devuelve 0. */
  async hit(
    counter: EscalationCounter,
    siteId: string,
    ipH: string,
    cfg: Pick<EscalationConfig, "windowSeconds">,
  ): Promise<number> {
    if (ipH === "") return 0;
    const key = this.key(counter, siteId, ipH, cfg);
    return (await this.viaRedis(key, cfg.windowSeconds)) ?? this.viaMemory(key, cfg);
  }

  /** Valor actual del contador sin sumar (lectura); `ipH` vacío devuelve 0. */
  async peek(
    counter: EscalationCounter,
    siteId: string,
    ipH: string,
    cfg: Pick<EscalationConfig, "windowSeconds">,
  ): Promise<number> {
    if (ipH === "") return 0;
    const key = this.key(counter, siteId, ipH, cfg);
    const client = this.redis.client;
    if (client !== undefined) {
      try {
        const n = Number((await client.get(key)) ?? "0");
        if (Number.isFinite(n)) return n;
      } catch {
        // cae a la memoria del pod
      }
    }
    return this.memory.get(key) ?? 0;
  }

  private async viaRedis(key: string, windowSeconds: number): Promise<number | undefined> {
    const client = this.redis.client;
    if (client === undefined) return undefined;
    try {
      const results = await client
        .multi()
        .incr(key)
        .pexpire(key, 2 * windowSeconds * 1000)
        .exec();
      const hits = Number(results?.[0]?.[1]);
      if (!Number.isFinite(hits)) throw new Error("ESCALATION_STORE");
      return hits;
    } catch {
      if (!this.warnedFallback) {
        this.warnedFallback = true;
        this.logger.warn("Redis no disponible para la escalada por volumen: memoria por pod");
      }
      return undefined;
    }
  }

  private viaMemory(key: string, cfg: Pick<EscalationConfig, "windowSeconds">): number {
    const suffix = `:${String(cfg.windowSeconds)}:${String(this.bucket(cfg))}`;
    for (const k of this.memory.keys()) {
      // purga de ventanas vencidas de la misma duración
      if (k.includes(`:${String(cfg.windowSeconds)}:`) && !k.endsWith(suffix)) {
        this.memory.delete(k);
      }
    }
    if (this.memory.size >= MEMORY_CAP && !this.memory.has(key)) {
      const oldest = this.memory.keys().next().value;
      if (oldest !== undefined) this.memory.delete(oldest);
    }
    const hits = (this.memory.get(key) ?? 0) + 1;
    this.memory.set(key, hits);
    return hits;
  }
}
