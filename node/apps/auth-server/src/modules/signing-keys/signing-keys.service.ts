// Servicio de claves de firma. Patrón: facade sobre repositorio + core criptográfico.
//  - La privada se guarda SOLO como bloque GKB-1 (usage `sign`, mode `generate-only`,
//    exportability `none`): `unwrapKey` hace cumplir el uso; exportarla lanza EXPORT_DENIED.
//  - Rotación en dos tiempos, bajo advisory lock e idempotente (spec/TOKENS.md §6):
//      1. PRE-PUBLICACIÓN: la clave siguiente se genera y entra en la JWKS como `pending`,
//         al menos 2 x JWKS_CACHE_SECONDS antes de activarse, para que los verificadores con la
//         JWKS en caché ya la conozcan cuando empiece a firmar. Mientras es `pending` NUNCA firma.
//      2. ACTIVACIÓN: llegada la hora (y cumplido ese margen) se retira la activa y se activa la
//         pendiente en una sola transacción. Rotar también si cambió SIGNING_ALG.
//    La primera clave del sistema entra directo como `active`: no hay verificadores con caché.
//  - Dos FAMILIAS de claves (spec/PQ-PROFILES): la clásica (ES256/RS256) y la PQ (ML-DSA-65, JWK
//    `AKP`), cada una con su activa y su pendiente. La PQ se crea a pedido (al configurar un
//    perfil `hybrid` o `pq`) y desde entonces rota con la misma regla; un despliegue `classic`
//    nunca publica claves AKP en la JWKS.
//  - JWKS: la activa, la pendiente y las retiradas mientras `verifyUntil` (retiredAt + TTL máx.
//    de token + skew) siga en el futuro, es decir, mientras pueda quedar vivo un token firmado.
import { Inject, Injectable, Logger, type OnApplicationBootstrap } from "@nestjs/common";
import { unwrapKey, wipe, wrapKey, type GkbHeader } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { AuditSinkAdapter } from "../audit/audit-sink.adapter";
import { AuditService, GLOBAL_AUDIT_SCOPE } from "../audit/audit.service";
import {
  familyOf,
  generateSigningKey,
  privateKeyFromMaterial,
  type KeyFamily,
  type PublicSigningJwk,
} from "./key-material";
import {
  type SigningKeyRecord,
  SigningKeyRepository,
  type SigningKeyStore,
} from "./signing-key.repository";
import type { KeyObject } from "node:crypto";

const SYSTEM_ACTOR = "system:signing-keys";

export type RotationOutcome = "created" | "pre-published" | "rotated" | "not-due" | "locked";

/** Margen de pre-publicación: la pendiente se publica al menos este múltiplo de la caché JWKS antes. */
const PRE_PUBLISH_CACHE_FACTOR = 2;

/** Vista administrativa de una clave: nunca incluye el bloque privado. */
export interface SigningKeyView {
  readonly kid: string;
  readonly alg: string;
  readonly state: "active" | "pending" | "retired";
  readonly masterKeyVersion: number;
  readonly activatedAt: string;
  readonly publishedAt: string | null;
  readonly retiredAt: string | null;
  /** Hasta cuándo la JWKS la publica (retiradas) o `null`. */
  readonly verifyUntil: string | null;
  /** Si la JWKS la publica ahora. */
  readonly published: boolean;
}

export type RotationRequestOutcome = "pre-published" | "pending-exists" | "locked";
export type RetireOutcome =
  "retired" | "cancelled" | "active-key" | "already-retired" | "unknown" | "locked";

export interface ActiveSigningKey {
  readonly kid: string;
  readonly alg: "ES256" | "RS256";
  readonly privateKey: KeyObject;
}

/** Clave PQ activa: la semilla ML-DSA-65 solo vale dentro del callback (se borra al volver). */
export interface ActivePqSigningKey {
  readonly kid: string;
  readonly seed: Uint8Array;
}

interface GeneratedKeyInfo {
  readonly kid: string;
  readonly alg: string;
  readonly masterKeyVersion: number;
}

@Injectable()
export class SigningKeysService implements OnApplicationBootstrap {
  private readonly logger = new Logger(SigningKeysService.name);
  private readonly sink: AuditSinkAdapter;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly repo: SigningKeyRepository,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {
    this.sink = new AuditSinkAdapter(audit, GLOBAL_AUDIT_SCOPE);
  }

  /** Fail-closed: sin clave activa el servidor no emite tokens, así que se crea al arrancar. */
  async onApplicationBootstrap(): Promise<void> {
    const outcome = await this.rotateIfDue();
    if (outcome === "locked" && (await this.repo.findActive("classic")) === null) {
      throw new Error("SIGNING_KEY_UNAVAILABLE");
    }
  }

  /** Margen mínimo, en ms, entre publicar una clave y poder activarla. */
  private prePublishMs(): number {
    return this.config.signing.jwksCacheSeconds * PRE_PUBLISH_CACHE_FACTOR * 1000;
  }

  /** Instante en que la clave activa debe ser reemplazada (ya, si cambió el algoritmo). */
  private dueAt(active: SigningKeyRecord, now: Date): Date {
    if (familyOf(active.alg) === "classic" && active.alg !== this.config.signing.alg) return now;
    return new Date(active.activatedAt.getTime() + this.config.signing.rotationDays * 86_400_000);
  }

  /**
   * Crea la primera clave o avanza la rotación (clásica siempre; PQ solo si ya existe). Seguro de
   * llamar desde N pods a la vez.
   */
  async rotateIfDue(): Promise<RotationOutcome> {
    const result = await this.repo.withRotationLock(async (store) => {
      const classic = await this.rotateUnderLock(store, "classic");
      const hasPq =
        (await store.findActive("pq")) !== null || (await store.findPending("pq")) !== null;
      if (!hasPq) return classic;
      const pq = await this.rotateUnderLock(store, "pq");
      return classic === "not-due" ? pq : classic;
    });
    return result.acquired ? result.value : "locked";
  }

  private async rotateUnderLock(
    store: SigningKeyStore,
    family: KeyFamily,
  ): Promise<RotationOutcome> {
    const now = this.clock.nowDate();
    const active = await store.findActive(family);
    if (active === null) {
      await this.insertKey(store, family, "active", now, now);
      return "created";
    }
    const pending = await store.findPending(family);
    if (pending !== null) return this.activateIfMature(store, active, pending, now);

    // Sin pendiente: se pre-publica con `prePublishMs` de anticipación respecto del vencimiento.
    const dueAt = this.dueAt(active, now);
    const lead = this.prePublishMs();
    if (now.getTime() < dueAt.getTime() - lead) return "not-due";
    // Nunca antes de `now + lead`, ni siquiera si ya venció o cambió el algoritmo.
    const activatesAt = new Date(Math.max(dueAt.getTime(), now.getTime() + lead));
    const generated = await this.insertKey(store, family, "pending", activatesAt, now);
    await this.auditKey("key.prepublish", generated, `activates=${activatesAt.toISOString()}`);
    return "pre-published";
  }

  /** Activa la pendiente si llegó su hora y se cumplió el margen desde que se publicó. */
  private async activateIfMature(
    store: SigningKeyStore,
    active: SigningKeyRecord,
    pending: SigningKeyRecord,
    now: Date,
  ): Promise<RotationOutcome> {
    const earliest = (pending.publishedAt?.getTime() ?? 0) + this.prePublishMs();
    if (now.getTime() < pending.activatedAt.getTime() || now.getTime() < earliest) {
      return "not-due";
    }
    const verifyUntil = new Date(
      now.getTime() +
        (this.config.signing.accessTokenMaxTtlSeconds + this.config.signing.clockSkewSeconds) *
          1000,
    );
    // Primero se retira la vieja: a lo sumo una clave `active` a la vez (índice parcial único).
    await store.retire(active.id, now, verifyUntil);
    await store.activate(pending.id, now);
    await this.audit.recordSafe({
      scope: GLOBAL_AUDIT_SCOPE,
      actor: SYSTEM_ACTOR,
      action: "key.rotate",
      resource: `signing_key:${pending.kid}`,
      outcome: "success",
      reason: `alg=${pending.alg} mk=${String(pending.masterKeyVersion)} retired=${active.kid}`,
    });
    this.logger.log(`Clave de firma rotada: kid=${pending.kid} alg=${pending.alg}`);
    return "rotated";
  }

  /** Genera una clave y la guarda con su bloque GKB-1; devuelve lo necesario para auditarla. */
  private async insertKey(
    store: SigningKeyStore,
    family: KeyFamily,
    state: "active" | "pending",
    activatedAt: Date,
    publishedAt: Date,
  ): Promise<GeneratedKeyInfo> {
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const generated = generateSigningKey(family === "pq" ? "ML-DSA-65" : this.config.signing.alg);
    const header: GkbHeader = {
      alg: generated.gkbAlg,
      usage: "sign",
      mode: "generate-only",
      exportability: "none",
      version,
      kid: generated.kid,
      notAfter: "",
    };
    let block: string;
    try {
      block = wrapKey(ring, header, generated.material);
    } finally {
      wipe(generated.material);
    }
    await store.insert({
      state,
      kid: generated.kid,
      alg: generated.alg,
      publicJwk: generated.publicJwk,
      privateKeyBlock: block,
      masterKeyVersion: version,
      activatedAt,
      publishedAt,
    });
    const info = { kid: generated.kid, alg: generated.alg, masterKeyVersion: version };
    if (state === "active") await this.auditKey("key.generate", info, "");
    return info;
  }

  private async auditKey(action: string, key: GeneratedKeyInfo, extra: string): Promise<void> {
    await this.audit.recordSafe({
      scope: GLOBAL_AUDIT_SCOPE,
      actor: SYSTEM_ACTOR,
      action,
      resource: `signing_key:${key.kid}`,
      outcome: "success",
      reason: `alg=${key.alg} mk=${String(key.masterKeyVersion)}${extra === "" ? "" : ` ${extra}`}`,
    });
    this.logger.log(`Clave de firma (${action}): kid=${key.kid} alg=${key.alg}`);
  }

  private view(k: SigningKeyRecord, now: Date): SigningKeyView {
    return {
      kid: k.kid,
      alg: k.alg,
      state: k.state,
      masterKeyVersion: k.masterKeyVersion,
      activatedAt: k.activatedAt.toISOString(),
      publishedAt: k.publishedAt?.toISOString() ?? null,
      retiredAt: k.retiredAt?.toISOString() ?? null,
      verifyUntil: k.verifyUntil?.toISOString() ?? null,
      published:
        k.state !== "retired" ||
        (k.verifyUntil !== null && k.verifyUntil.getTime() > now.getTime()),
    };
  }

  /** Las últimas claves con su estado (consola de administración). */
  async listKeys(): Promise<SigningKeyView[]> {
    const now = this.clock.nowDate();
    return (await this.repo.listAll(100)).map((k) => this.view(k, now));
  }

  /**
   * Rotación a pedido de un administrador: pre-publica YA la clave siguiente (entra en la JWKS como
   * `pending`) y el job la activa cuando se cumple el margen de pre-publicación. Una sola pendiente a
   * la vez; bajo el mismo advisory lock que la rotación automática.
   */
  async requestRotation(
    actor: string,
    family: KeyFamily = "classic",
  ): Promise<{ outcome: RotationRequestOutcome; key?: SigningKeyView }> {
    const result = await this.repo.withRotationLock(async (store) => {
      const now = this.clock.nowDate();
      if ((await store.findPending(family)) !== null) {
        return { outcome: "pending-exists" as const };
      }
      if (family === "pq" && (await store.findActive("pq")) === null) {
        // Sin clave PQ todavía: la primera entra activa (no hay verificadores con caché).
        const first = await this.insertKey(store, "pq", "active", now, now);
        const created = await store.findByKid(first.kid);
        return {
          outcome: "pre-published" as const,
          ...(created === null ? {} : { key: this.view(created, now) }),
        };
      }
      const activatesAt = new Date(now.getTime() + this.prePublishMs());
      const info = await this.insertKey(store, family, "pending", activatesAt, now);
      await this.auditKey(
        "key.prepublish",
        info,
        `activates=${activatesAt.toISOString()} by=${actor}`,
      );
      const created = await store.findByKid(info.kid);
      return {
        outcome: "pre-published" as const,
        ...(created === null ? {} : { key: this.view(created, now) }),
      };
    });
    return result.acquired ? result.value : { outcome: "locked" };
  }

  /**
   * Retira una clave a pedido: una `pending` se cancela (sale de la JWKS ya); una `retired` que aún se
   * publica deja de publicarse ya (retiro anticipado de verificación, p. ej. clave comprometida);
   * la `active` no se retira (primero hay que rotar).
   */
  async retireKey(kid: string): Promise<RetireOutcome> {
    const result = await this.repo.withRotationLock(async (store): Promise<RetireOutcome> => {
      const now = this.clock.nowDate();
      const key = await store.findByKid(kid);
      if (key === null) return "unknown";
      if (key.state === "active") return "active-key";
      if (key.state === "pending") {
        await store.retire(key.id, now, now);
        return "cancelled";
      }
      if (key.verifyUntil === null || key.verifyUntil.getTime() <= now.getTime()) {
        return "already-retired";
      }
      await store.endVerification(key.id, now);
      return "retired";
    });
    return result.acquired ? result.value : "locked";
  }

  /** JWKS pública (RFC 7517): solo claves públicas, activa primero. */
  async getJwks(): Promise<{ keys: PublicSigningJwk[] }> {
    const rows = await this.repo.listPublishable(this.clock.nowDate());
    return { keys: rows.map((r) => r.publicJwk) };
  }

  /**
   * Garantiza que exista una clave PQ activa (se llama al configurar un perfil `hybrid` o `pq` y
   * antes de emitir con uno). Devuelve `true` si la creó. Bajo el lock de rotación.
   */
  async ensurePqKey(actor: string): Promise<boolean> {
    const result = await this.repo.withRotationLock(async (store) => {
      if ((await store.findActive("pq")) !== null) return false;
      const info = await this.insertKey(
        store,
        "pq",
        "active",
        this.clock.nowDate(),
        this.clock.nowDate(),
      );
      await this.auditKey("key.generate", info, `by=${actor}`);
      return true;
    });
    if (!result.acquired) {
      // Otro pod la está creando: se confirma que ya exista (fallo cerrado si no).
      if ((await this.repo.findActive("pq")) === null) throw new Error("SIGNING_KEY_UNAVAILABLE");
      return false;
    }
    return result.value;
  }

  /** Algoritmos de firma que se publican en discovery (activa y retiradas vigentes). */
  async publishedAlgorithms(): Promise<string[]> {
    const { keys } = await this.getJwks();
    return [...new Set(keys.map((k) => k.alg))];
  }

  /**
   * Ejecuta `fn` con la clave privada activa. El material se desenvuelve de GKB-1 con enforcement
   * (`sign` permitido; `export` jamás) y se borra al terminar. No retener el `KeyObject`.
   */
  async withActiveKey<T>(fn: (key: ActiveSigningKey) => T | Promise<T>): Promise<T> {
    const record = await this.repo.findActive("classic");
    if (record === null || record.alg === "ML-DSA-65") throw new Error("SIGNING_KEY_UNAVAILABLE");
    const alg = record.alg;
    const wrapped = unwrapKey(this.keys.ring, record.privateKeyBlock, this.sink);
    const now = this.clock.nowSeconds();
    try {
      return await wrapped.withKey("sign", { now, actor: SYSTEM_ACTOR }, (material) =>
        fn({
          kid: record.kid,
          alg,
          privateKey: privateKeyFromMaterial(alg, material),
        }),
      );
    } finally {
      wrapped.destroy(SYSTEM_ACTOR, now);
    }
  }

  /**
   * Como `withActiveKey` para la clave ML-DSA-65: entrega la semilla desenvuelta de GKB-1 (usage
   * `sign`) y la borra al terminar. `fn` debe firmar de forma SÍNCRONA: la semilla no sobrevive al
   * callback. Si todavía no hay clave PQ se crea (perfil configurado sin clave: se autocura).
   */
  async withActivePqKey<T>(fn: (key: ActivePqSigningKey) => T): Promise<T> {
    let record = await this.repo.findActive("pq");
    if (record === null) {
      await this.ensurePqKey(SYSTEM_ACTOR);
      record = await this.repo.findActive("pq");
    }
    if (record === null) throw new Error("SIGNING_KEY_UNAVAILABLE");
    const wrapped = unwrapKey(this.keys.ring, record.privateKeyBlock, this.sink);
    const now = this.clock.nowSeconds();
    try {
      return wrapped.withKey("sign", { now, actor: SYSTEM_ACTOR }, (material) =>
        fn({ kid: record.kid, seed: material }),
      );
    } finally {
      wrapped.destroy(SYSTEM_ACTOR, now);
    }
  }

  /** Para pruebas y consola: espera a que se vacíe la cola de auditoría de rechazos. */
  flushAudit(): Promise<void> {
    return this.sink.flush();
  }
}
