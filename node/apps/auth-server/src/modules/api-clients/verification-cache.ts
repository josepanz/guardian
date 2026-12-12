// Caché de verificación positiva (GAK-1 §5, WORKPLAN §3): evita repetir el HMAC y las consultas en
// cada request de `basic` y `api_key`. Patrón: decorator sobre `LruTtlCache` del core + índice
// inverso por cliente. Reglas: clave = hash del header (nunca el header), TTL ≤ 60 s, SIN
// stale-if-error (una entrada vencida se descarta), y se invalida por cliente apenas llega un
// evento del feed de revocaciones (local o de otra réplica).
import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import type { ApiClient, ClientProfile } from "@prisma/client";
import { LruTtlCache, sha256B64u } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { CredentialEventsService } from "./credential-events.service";

export interface CachedIdentity {
  readonly apiClient: ApiClient;
  readonly profile: ClientProfile | null;
  readonly tenantPublicId: string;
  readonly kid: string | undefined;
  /** Segundos Unix hasta cuando vale la credencial presentada (gracia o vencimiento), o `null`. */
  readonly validUntil: number | null;
}

const MAX_ENTRIES = 10_000;
const MAX_KEYS_PER_CLIENT = 64;

@Injectable()
export class VerificationCache implements OnModuleInit, OnModuleDestroy {
  private readonly cache: LruTtlCache<CachedIdentity>;
  private readonly byClient = new Map<string, Set<string>>();
  private unsubscribe: (() => void) | undefined;

  constructor(
    @Inject(APP_CONFIG) config: AppConfig,
    private readonly clock: ClockService,
    private readonly events: CredentialEventsService,
  ) {
    this.cache = new LruTtlCache(MAX_ENTRIES, config.clientApi.cacheSeconds, () =>
      this.clock.nowSeconds(),
    );
  }

  onModuleInit(): void {
    this.unsubscribe = this.events.subscribe((e) => {
      this.invalidateClient(e.clientId);
    });
  }

  onModuleDestroy(): void {
    this.unsubscribe?.();
  }

  /** Clave de caché: hash del valor presentado (header). */
  static keyOf(mode: string, presented: string): string {
    return `${mode}:${sha256B64u(presented)}`;
  }

  get(key: string): CachedIdentity | undefined {
    return this.cache.get(key);
  }

  set(key: string, identity: CachedIdentity): void {
    this.cache.set(key, identity);
    const clientId = identity.apiClient.clientId;
    const keys = this.byClient.get(clientId) ?? new Set<string>();
    keys.add(key);
    if (keys.size > MAX_KEYS_PER_CLIENT) {
      const oldest = keys.values().next();
      if (!oldest.done) {
        keys.delete(oldest.value);
        this.cache.invalidate(oldest.value);
      }
    }
    this.byClient.set(clientId, keys);
  }

  /** Descarta todo lo cacheado de un cliente (revocación, suspensión, rotación, edición). */
  invalidateClient(clientId: string): void {
    const keys = this.byClient.get(clientId);
    if (keys === undefined) return;
    for (const key of keys) this.cache.invalidate(key);
    this.byClient.delete(clientId);
  }
}
