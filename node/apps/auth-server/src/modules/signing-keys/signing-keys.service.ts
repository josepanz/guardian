// Servicio de claves de firma. Patrón: facade sobre repositorio + core criptográfico.
//  - La privada se guarda SOLO como bloque GKB-1 (usage `sign`, mode `generate-only`,
//    exportability `none`): `unwrapKey` hace cumplir el uso; exportarla lanza EXPORT_DENIED.
//  - Rotación: bajo advisory lock, atómica (retira la activa y crea la nueva), idempotente
//    (si otro pod ya rotó, "no vence" y no hace nada). Rotar también si cambió SIGNING_ALG.
//  - JWKS: la activa más las retiradas mientras `verifyUntil` (retiredAt + TTL máx. de token +
//    skew) siga en el futuro, es decir, mientras pueda quedar vivo un token firmado con ellas.
import { Inject, Injectable, Logger, type OnApplicationBootstrap } from "@nestjs/common";
import { unwrapKey, wipe, wrapKey, type GkbHeader } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { AuditSinkAdapter } from "../audit/audit-sink.adapter";
import { AuditService, GLOBAL_AUDIT_SCOPE } from "../audit/audit.service";
import { generateSigningKey, privateKeyFromMaterial, type PublicSigningJwk } from "./key-material";
import {
  type SigningKeyRecord,
  SigningKeyRepository,
  type SigningKeyStore,
} from "./signing-key.repository";
import type { KeyObject } from "node:crypto";

const SYSTEM_ACTOR = "system:signing-keys";

export type RotationOutcome = "created" | "rotated" | "not-due" | "locked";

export interface ActiveSigningKey {
  readonly kid: string;
  readonly alg: "ES256" | "RS256";
  readonly privateKey: KeyObject;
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
    if (outcome === "locked" && (await this.repo.findActive()) === null) {
      throw new Error("SIGNING_KEY_UNAVAILABLE");
    }
  }

  private isDue(active: SigningKeyRecord | null, now: Date): boolean {
    if (active === null) return true;
    if (active.alg !== this.config.signing.alg) return true;
    const ageMs = now.getTime() - active.activatedAt.getTime();
    return ageMs >= this.config.signing.rotationDays * 86_400_000;
  }

  /** Crea la primera clave o rota la vencida. Seguro de llamar desde N pods a la vez. */
  async rotateIfDue(): Promise<RotationOutcome> {
    const result = await this.repo.withRotationLock((store) => this.rotateUnderLock(store));
    return result.acquired ? result.value : "locked";
  }

  private async rotateUnderLock(store: SigningKeyStore): Promise<RotationOutcome> {
    const now = this.clock.nowDate();
    const active = await store.findActive();
    if (!this.isDue(active, now)) return "not-due";

    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const generated = generateSigningKey(this.config.signing.alg);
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

    if (active !== null) {
      const retiredAt = now;
      const verifyUntil = new Date(
        now.getTime() +
          (this.config.signing.accessTokenMaxTtlSeconds + this.config.signing.clockSkewSeconds) *
            1000,
      );
      await store.retire(active.id, retiredAt, verifyUntil);
    }
    await store.insertActive({
      kid: generated.kid,
      alg: generated.alg,
      publicJwk: generated.publicJwk,
      privateKeyBlock: block,
      masterKeyVersion: version,
      activatedAt: now,
    });

    const action = active === null ? "key.generate" : "key.rotate";
    await this.audit.recordSafe({
      scope: GLOBAL_AUDIT_SCOPE,
      actor: SYSTEM_ACTOR,
      action,
      resource: `signing_key:${generated.kid}`,
      outcome: "success",
      reason: `alg=${generated.alg} mk=${String(version)}${active === null ? "" : ` retired=${active.kid}`}`,
    });
    this.logger.log(
      `Clave de firma ${active === null ? "generada" : "rotada"}: kid=${generated.kid} alg=${generated.alg}`,
    );
    return active === null ? "created" : "rotated";
  }

  /** JWKS pública (RFC 7517): solo claves públicas, activa primero. */
  async getJwks(): Promise<{ keys: PublicSigningJwk[] }> {
    const rows = await this.repo.listPublishable(this.clock.nowDate());
    return { keys: rows.map((r) => r.publicJwk) };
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
    const record = await this.repo.findActive();
    if (record === null) throw new Error("SIGNING_KEY_UNAVAILABLE");
    const wrapped = unwrapKey(this.keys.ring, record.privateKeyBlock, this.sink);
    const now = this.clock.nowSeconds();
    try {
      return await wrapped.withKey("sign", { now, actor: SYSTEM_ACTOR }, (material) =>
        fn({
          kid: record.kid,
          alg: record.alg,
          privateKey: privateKeyFromMaterial(record.alg, material),
        }),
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
