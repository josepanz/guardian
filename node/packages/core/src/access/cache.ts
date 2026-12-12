// Caché de verificaciones positivas con TTL por entrada (<= 60 s, GAK-1 §5), LRU y etiquetas para
// invalidar por `kid` o `clientId` cuando llega una revocación. Patrón: caché con índice
// secundario. Sin stale-if-error: lo vencido se descarta y nunca se sirve.
export const MAX_VERIFICATION_TTL_SECONDS = 60;

export interface Invalidatable {
  /** Descarta de inmediato todo lo cacheado para esa etiqueta (`kid` o `clientId`). */
  invalidate(tag: string): void;
}

interface Slot<V> {
  readonly value: V;
  readonly expiresAt: number;
  readonly tags: readonly string[];
}

export class VerificationCache<V> implements Invalidatable {
  readonly #map = new Map<string, Slot<V>>();
  readonly #byTag = new Map<string, Set<string>>();

  constructor(
    private readonly maxEntries: number,
    private readonly ttlSeconds: number,
    private readonly clock: () => number,
  ) {
    if (maxEntries < 1 || ttlSeconds <= 0 || ttlSeconds > MAX_VERIFICATION_TTL_SECONDS) {
      throw new Error("INVALID_CACHE_PARAMS");
    }
  }

  get(key: string): V | undefined {
    const slot = this.#map.get(key);
    if (slot === undefined) return undefined;
    if (this.clock() >= slot.expiresAt) {
      this.#drop(key);
      return undefined;
    }
    this.#map.delete(key);
    this.#map.set(key, slot);
    return slot.value;
  }

  /** `hardExpiry` (segundos Unix) acota el TTL: nunca se sirve algo ya vencido en origen. */
  set(key: string, value: V, tags: readonly string[], hardExpiry?: number): void {
    this.#drop(key);
    const expiresAt = Math.min(this.clock() + this.ttlSeconds, hardExpiry ?? Infinity);
    if (expiresAt <= this.clock()) return;
    this.#map.set(key, { value, expiresAt, tags });
    for (const t of tags) {
      const keys = this.#byTag.get(t) ?? new Set<string>();
      keys.add(key);
      this.#byTag.set(t, keys);
    }
    if (this.#map.size > this.maxEntries) {
      const oldest = this.#map.keys().next();
      if (!oldest.done) this.#drop(oldest.value);
    }
  }

  invalidate(tag: string): void {
    for (const key of [...(this.#byTag.get(tag) ?? [])]) this.#drop(key);
    this.#byTag.delete(tag);
  }

  get size(): number {
    return this.#map.size;
  }

  #drop(key: string): void {
    const slot = this.#map.get(key);
    if (slot === undefined) return;
    this.#map.delete(key);
    for (const t of slot.tags) this.#byTag.get(t)?.delete(key);
  }
}
