// Límite de tasa OPCIONAL por sitio e IP (`config.rateLimit`). Patrón: igual que el límite por API
// Client — contador de ventana fija de 60 s en Redis (compartido entre pods); sin Redis, o si falla,
// memoria por pod (con aviso). Sin valor configurado no hace nada: rige solo el límite global del
// throttler. La clave lleva el id del sitio y el `ipH` (HMAC con fecha), nunca la IP.
import { Injectable, Logger } from "@nestjs/common";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { RedisService } from "../../core/redis/redis.service";

const WINDOW_SECONDS = 60;
const MEMORY_CAP = 100_000;

@Injectable()
export class SiteRateLimiter {
  private readonly logger = new Logger(SiteRateLimiter.name);
  private readonly memory = new Map<string, number>();
  private warnedFallback = false;

  constructor(
    private readonly redis: RedisService,
    private readonly clock: ClockService,
  ) {}

  /**
   * Cuenta una solicitud de `route` y lanza 429 (`Retry-After` hasta el fin de la ventana) si
   * supera `limit`. `limit === undefined`: sin límite propio.
   */
  async check(
    siteId: string,
    route: "issue" | "solve" | "redeem" | "siteverify",
    limit: number | undefined,
    ipH: string,
  ): Promise<void> {
    if (limit === undefined) return;
    const now = this.clock.nowSeconds();
    const bucket = Math.floor(now / WINDOW_SECONDS);
    const key = `gdn:captcha:rl:${siteId}:${route}:${ipH === "" ? "none" : ipH}:${String(bucket)}`;
    const hits = (await this.viaRedis(key)) ?? this.viaMemory(key, bucket);
    if (hits > limit) throw new RateLimitedException(WINDOW_SECONDS - (now % WINDOW_SECONDS));
  }

  private async viaRedis(key: string): Promise<number | undefined> {
    const client = this.redis.client;
    if (client === undefined) return undefined;
    try {
      const results = await client
        .multi()
        .incr(key)
        .pexpire(key, 2 * WINDOW_SECONDS * 1000)
        .exec();
      const hits = Number(results?.[0]?.[1]);
      if (!Number.isFinite(hits)) throw new Error("RATE_LIMIT_STORE");
      return hits;
    } catch {
      if (!this.warnedFallback) {
        this.warnedFallback = true;
        this.logger.warn("Redis no disponible para el límite por sitio: memoria por pod");
      }
      return undefined;
    }
  }

  private viaMemory(key: string, bucket: number): number {
    for (const k of this.memory.keys()) {
      if (!k.endsWith(`:${String(bucket)}`)) this.memory.delete(k);
    }
    if (this.memory.size >= MEMORY_CAP && !this.memory.has(key)) {
      // Tope de memoria: se descarta la entrada más antigua (una ventana ya casi vencida).
      const oldest = this.memory.keys().next().value;
      if (oldest !== undefined) this.memory.delete(oldest);
    }
    const hits = (this.memory.get(key) ?? 0) + 1;
    this.memory.set(key, hits);
    return hits;
  }
}
