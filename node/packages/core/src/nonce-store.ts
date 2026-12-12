// NonceStore (GRS-1 §5): "SET NX con TTL" abstraído. Patrón: strategy (memory / redis).
// Contrato: `consume` devuelve `true` si el nonce era nuevo y `false` si ya existía (replay).
// Un store caído DEBE lanzar: el verificador lo traduce a STORE_UNAVAILABLE (fallo cerrado, 503).

export interface NonceStore {
  consume(key: string, ttlSeconds: number): Promise<boolean>;
}

/** Store en memoria por proceso: solo para desarrollo y pruebas (en producción, Redis). */
export class MemoryNonceStore implements NonceStore {
  readonly #seen = new Map<string, number>();

  constructor(private readonly clock: () => number) {}

  consume(key: string, ttlSeconds: number): Promise<boolean> {
    const now = this.clock();
    for (const [k, exp] of this.#seen) if (exp <= now) this.#seen.delete(k);
    const existing = this.#seen.get(key);
    if (existing !== undefined && existing > now) return Promise.resolve(false);
    this.#seen.set(key, now + ttlSeconds);
    return Promise.resolve(true);
  }
}

/**
 * Subconjunto estructural de `ioredis` que usa el store. `ioredis` es peer opcional: el core no lo
 * importa, el consumidor pasa su cliente (`new Redis(...)`).
 */
export interface RedisLike {
  set(key: string, value: string, mode: "EX", ttl: number, nx: "NX"): Promise<"OK" | null>;
}

/** Store sobre Redis: `SET key 1 EX ttl NX` (atómico). */
export class RedisNonceStore implements NonceStore {
  constructor(
    private readonly redis: RedisLike,
    private readonly keyPrefix = "gdn:nonce:",
  ) {}

  async consume(key: string, ttlSeconds: number): Promise<boolean> {
    const reply = await this.redis.set(
      this.keyPrefix + key,
      "1",
      "EX",
      Math.ceil(ttlSeconds),
      "NX",
    );
    return reply === "OK";
  }
}
