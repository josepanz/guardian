// Caché corta de configuración operativa. Patrón: cache-aside con TTL corto e invalidación en el
// cambio — con Redis la caché es compartida entre réplicas (la invalidación llega a todas); sin
// Redis es memoria por pod (otra réplica ve el valor viejo hasta `CONFIG_CACHE_TTL_SECONDS`). Un
// error de Redis cuenta como fallo de caché (se lee de la base), nunca como valor.
import { Injectable, Logger } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { RedisService } from "../../core/redis/redis.service";

export const CONFIG_CACHE_TTL_SECONDS = 30;
const PREFIX = "guardian:cfg:";

export type CacheLookup = { readonly hit: true; readonly value: unknown } | { readonly hit: false };

@Injectable()
export class ConfigCacheService {
  private readonly logger = new Logger(ConfigCacheService.name);
  private readonly local = new Map<string, { value: unknown; expiresAt: number }>();

  constructor(
    private readonly redis: RedisService,
    private readonly clock: ClockService,
  ) {}

  async get(key: string): Promise<CacheLookup> {
    const client = this.redis.client;
    if (client !== undefined) {
      try {
        const raw = await client.get(PREFIX + key);
        return raw === null ? { hit: false } : { hit: true, value: JSON.parse(raw) as unknown };
      } catch {
        return { hit: false };
      }
    }
    const entry = this.local.get(key);
    if (entry === undefined || entry.expiresAt <= this.clock.nowDate().getTime()) {
      this.local.delete(key);
      return { hit: false };
    }
    return { hit: true, value: entry.value };
  }

  async set(key: string, value: unknown): Promise<void> {
    const client = this.redis.client;
    if (client !== undefined) {
      try {
        await client.set(PREFIX + key, JSON.stringify(value), "EX", CONFIG_CACHE_TTL_SECONDS);
      } catch {
        this.logger.warn("no se pudo escribir la caché de configuración en Redis");
      }
      return;
    }
    this.local.set(key, {
      value,
      expiresAt: this.clock.nowDate().getTime() + CONFIG_CACHE_TTL_SECONDS * 1000,
    });
  }

  /** Quita la entrada en el almacén compartido (si hay) y en la memoria de este pod. */
  async invalidate(key: string): Promise<void> {
    this.local.delete(key);
    const client = this.redis.client;
    if (client === undefined) return;
    try {
      await client.del(PREFIX + key);
    } catch {
      this.logger.warn("no se pudo invalidar la caché de configuración en Redis");
    }
  }
}
