// Almacén de rate limit sobre Redis (o memoria). Patrón: strategy de `ThrottlerStorage` — con
// Redis el contador es compartido entre pods; sin Redis se delega al almacén en memoria del
// paquete. La clave nunca contiene la IP en claro: el tracker se hashea antes de salir del pod.
import { createHash } from "node:crypto";
import { Injectable } from "@nestjs/common";
import { ThrottlerStorageService } from "@nestjs/throttler";
import type { ThrottlerStorage } from "@nestjs/throttler";
import type { ThrottlerStorageRecord } from "@nestjs/throttler/dist/throttler-storage-record.interface";
import { RedisService } from "./redis.service";

@Injectable()
export class GuardianThrottlerStorage implements ThrottlerStorage {
  private readonly memory = new ThrottlerStorageService();

  constructor(private readonly redis: RedisService) {}

  async increment(
    key: string,
    ttl: number,
    limit: number,
    blockDuration: number,
    throttlerName: string,
  ): Promise<ThrottlerStorageRecord> {
    const client = this.redis.client;
    if (client === undefined) {
      return this.memory.increment(key, ttl, limit, blockDuration, throttlerName);
    }
    const hitsKey = redisKey(key, throttlerName);
    const blockKey = `${hitsKey}:block`;
    const results = await client.multi().incr(hitsKey).pttl(hitsKey).pttl(blockKey).exec();
    if (results === null) throw new Error("THROTTLE_STORE_UNAVAILABLE");
    const hits = Number(results[0]?.[1] ?? 1);
    let ttlMs = Number(results[1]?.[1] ?? -1);
    const blockMs = Number(results[2]?.[1] ?? -2);
    if (ttlMs < 0) {
      await client.pexpire(hitsKey, ttl);
      ttlMs = ttl;
    }
    if (blockMs > 0) {
      return {
        totalHits: hits,
        timeToExpire: Math.ceil(ttlMs / 1000),
        isBlocked: true,
        timeToBlockExpire: Math.ceil(blockMs / 1000),
      };
    }
    if (hits > limit && blockDuration > 0) {
      await client.set(blockKey, "1", "PX", blockDuration);
      return {
        totalHits: hits,
        timeToExpire: Math.ceil(ttlMs / 1000),
        isBlocked: true,
        timeToBlockExpire: Math.ceil(blockDuration / 1000),
      };
    }
    return {
      totalHits: hits,
      timeToExpire: Math.ceil(ttlMs / 1000),
      isBlocked: hits > limit,
      timeToBlockExpire: 0,
    };
  }

  /**
   * Hits vivos de `key` SIN sumar uno: para decidir antes de contar (lo usa el freno por fallos de la
   * atestación). Sin ventana abierta devuelve 0. En memoria es aproximado (por pod y por ventana).
   */
  async peek(
    key: string,
    throttlerName: string,
  ): Promise<{ readonly totalHits: number; readonly timeToExpire: number }> {
    const client = this.redis.client;
    if (client === undefined) {
      const rec = this.memory.storage.get(key);
      const now = Date.now();
      if (rec === undefined || rec.expiresAt <= now) return { totalHits: 0, timeToExpire: 0 };
      return {
        totalHits: rec.totalHits.get(throttlerName) ?? 0,
        timeToExpire: Math.ceil((rec.expiresAt - now) / 1000),
      };
    }
    const hitsKey = redisKey(key, throttlerName);
    const results = await client.multi().get(hitsKey).pttl(hitsKey).exec();
    if (results === null) throw new Error("THROTTLE_STORE_UNAVAILABLE");
    const ttlMs = Number(results[1]?.[1] ?? -2);
    if (ttlMs <= 0) return { totalHits: 0, timeToExpire: 0 };
    return {
      totalHits: Number(results[0]?.[1] ?? 0) || 0,
      timeToExpire: Math.ceil(ttlMs / 1000),
    };
  }
}

/** Clave en Redis: el tracker (puede tener una IP) se hashea antes de salir del pod. */
function redisKey(key: string, throttlerName: string): string {
  const hashed = createHash("sha256").update(key).digest("base64url").slice(0, 22);
  return `gdn:rl:${throttlerName}:${hashed}`;
}
