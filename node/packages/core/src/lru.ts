// Caché LRU con TTL para el lookup de `kid` (GAK-1 §4 capa 5 y §5: caché positiva ≤ 60 s).
// Sin stale-if-error: una entrada vencida se descarta y no se sirve nunca.
import { fail } from "./errors.js";

export const MAX_POSITIVE_CACHE_SECONDS = 60;

export class LruTtlCache<V> {
  readonly #map = new Map<string, { value: V; expiresAt: number }>();

  constructor(
    private readonly maxEntries: number,
    private readonly ttlSeconds: number,
    private readonly clock: () => number,
  ) {
    if (maxEntries < 1) fail("INVALID_PARAMS");
    if (ttlSeconds <= 0 || ttlSeconds > MAX_POSITIVE_CACHE_SECONDS) fail("INVALID_PARAMS");
  }

  get(key: string): V | undefined {
    const e = this.#map.get(key);
    if (e === undefined) return undefined;
    if (this.clock() >= e.expiresAt) {
      this.#map.delete(key);
      return undefined;
    }
    this.#map.delete(key);
    this.#map.set(key, e);
    return e.value;
  }

  set(key: string, value: V): void {
    this.#map.delete(key);
    this.#map.set(key, { value, expiresAt: this.clock() + this.ttlSeconds });
    if (this.#map.size > this.maxEntries) {
      const oldest = this.#map.keys().next();
      if (!oldest.done) this.#map.delete(oldest.value);
    }
  }

  /** Revocación push (SSE): descarta la entrada de inmediato. */
  invalidate(key: string): void {
    this.#map.delete(key);
  }

  get size(): number {
    return this.#map.size;
  }
}
