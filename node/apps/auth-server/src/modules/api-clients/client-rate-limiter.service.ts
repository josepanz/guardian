// Rate limit por API Client (`rateLimitPerMinute` + `burst`). Patrón: strategy con fallback — el
// contador vive en Redis (compartido entre réplicas) y, sin Redis o si Redis falla, en memoria por
// pod con warning (arquitectura regla 5). Ventana fija de 60 s; `burst` es la holgura sobre el
// límite dentro de la misma ventana. La clave lleva el id interno del cliente, nunca una IP.
import { Injectable, Logger } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { RedisService } from "../../core/redis/redis.service";

export interface RateDecision {
  readonly allowed: boolean;
  readonly retryAfterSeconds: number;
}

const WINDOW_SECONDS = 60;

@Injectable()
export class ClientRateLimiter {
  private readonly logger = new Logger(ClientRateLimiter.name);
  private readonly memory = new Map<string, number>();
  private warnedFallback = false;

  constructor(
    private readonly redis: RedisService,
    private readonly clock: ClockService,
  ) {}

  async check(client: {
    readonly id: string;
    readonly rateLimitPerMinute: number;
    readonly burst: number;
  }): Promise<RateDecision> {
    const now = this.clock.nowSeconds();
    const bucket = Math.floor(now / WINDOW_SECONDS);
    const key = `gdn:crl:${client.id}:${String(bucket)}`;
    const hits = (await this.viaRedis(key)) ?? this.viaMemory(key, bucket);
    return {
      allowed: hits <= client.rateLimitPerMinute + client.burst,
      retryAfterSeconds: WINDOW_SECONDS - (now % WINDOW_SECONDS),
    };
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
        this.logger.warn("Redis no disponible para el rate limit por cliente: memoria por pod");
      }
      return undefined;
    }
  }

  private viaMemory(key: string, bucket: number): number {
    for (const k of this.memory.keys()) {
      if (!k.endsWith(`:${String(bucket)}`)) this.memory.delete(k);
    }
    const hits = (this.memory.get(key) ?? 0) + 1;
    this.memory.set(key, hits);
    return hits;
  }
}
