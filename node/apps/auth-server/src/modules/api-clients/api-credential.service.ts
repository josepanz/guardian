// Credenciales GAK-1 (derivadas) y GAK-1A (clave pública) de un API Client. Patrón: servicio de
// dominio sobre el core.
//   GAK-1  : `generateApiKey`/`deriveApiKey` del core; no se guarda el secreto (modo derivado). La
//            rotación hace `generation++` en la misma fila (mismo `kid`) y deja la generación
//            anterior válida hasta `graceUntil`; atómica con `updateMany where generation = <leída>`.
//   GAK-1A : se registra una clave pública (ES256, Ed25519 o ML-DSA-65) y no hay secreto compartido;
//            la rotación crea una credencial nueva y la anterior vale hasta `graceUntil`.
// Los secretos devueltos se muestran UNA vez; nada de esto se loguea.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { ApiClient, ApiCredential, Prisma } from "@prisma/client";
import { GuardianError, deriveApiKey, generateApiKey, randomToken } from "@josepanz/guardian-core";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { parsePublicJwk, sanitizePublicJwk, type PublicKeyAlg } from "./signed-keys";

type Tx = Prisma.TransactionClient;

export interface IssuedApiKey {
  /** La key completa: se muestra UNA vez. */
  readonly key: string;
  readonly kid: string;
  readonly hint: string;
  readonly generation: number;
}

export interface RegisteredPublicKey {
  readonly kid: string;
  readonly alg: PublicKeyAlg;
  /** Solo los miembros públicos (lo guardado). */
  readonly publicJwk: Record<string, string>;
}

@Injectable()
export class ApiCredentialService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  private graceUntil(graceSeconds: number): Date {
    return new Date(this.clock.nowDate().getTime() + graceSeconds * 1000);
  }

  /** Emite una API key GAK-1 nueva (generación 1). `tenant` es `Tenant.publicId`. */
  async issueDerived(tx: Tx, apiClient: ApiClient, tenant: string): Promise<IssuedApiKey> {
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const env = this.config.clientApi.apiKeyEnv;
    const generated = generateApiKey(ring, {
      version,
      prefix: this.config.clientApi.apiKeyPrefix,
      env,
      tenant,
      client: apiClient.clientId,
      generation: 1,
    });
    await tx.apiCredential.create({
      data: {
        apiClientId: apiClient.id,
        kind: "api_key_derived",
        kid: generated.kid,
        env,
        masterKeyVersion: version,
        generation: 1,
        hint: generated.hint,
      },
    });
    return { key: generated.key, kid: generated.kid, hint: generated.hint, generation: 1 };
  }

  /** Rotación sin downtime: `generation++` con el mismo `kid`; la anterior vale hasta la gracia. */
  async rotateDerived(
    tx: Tx,
    credential: ApiCredential,
    apiClient: ApiClient,
    tenant: string,
    graceSeconds: number,
  ): Promise<IssuedApiKey> {
    if (
      credential.kind !== "api_key_derived" ||
      credential.status !== "active" ||
      credential.kid === null ||
      credential.env === null ||
      credential.masterKeyVersion === null
    ) {
      throw new ConflictException();
    }
    const generation = credential.generation + 1;
    let key: string;
    let hint: string;
    try {
      const next = deriveApiKey(
        this.keys.ring,
        {
          version: credential.masterKeyVersion,
          prefix: this.config.clientApi.apiKeyPrefix,
          env: credential.env,
          tenant,
          client: apiClient.clientId,
          generation,
        },
        credential.kid,
      );
      key = next.key;
      hint = next.hint;
    } catch (e) {
      // La versión de master key de la credencial ya no está `active`: no se puede emitir con ella.
      if (e instanceof GuardianError)
        throw new PolicyViolationException("ROTATION_BLOCKED", [e.code]);
      throw e;
    }
    const moved = await tx.apiCredential.updateMany({
      where: { id: credential.id, generation: credential.generation, status: "active" },
      data: { generation, hint, graceUntil: this.graceUntil(graceSeconds) },
    });
    if (moved.count !== 1) throw new ConflictException();
    return { key, kid: credential.kid, hint, generation };
  }

  /** Valida la JWK con el core (clave en la curva, largos, sin parte privada). */
  private checkJwk(jwk: unknown): { alg: PublicKeyAlg; publicJwk: Record<string, string> } {
    try {
      return { alg: parsePublicJwk(jwk).alg, publicJwk: sanitizePublicJwk(jwk) };
    } catch (e) {
      throw new PolicyViolationException("BAD_PUBLIC_KEY", [
        e instanceof GuardianError ? e.code : "BAD_KEY",
      ]);
    }
  }

  /** Registra una clave pública (GAK-1A). Valida con el core y descarta todo miembro privado. */
  async registerPublicKey(
    tx: Tx,
    apiClient: ApiClient,
    jwk: unknown,
  ): Promise<RegisteredPublicKey> {
    const { alg, publicJwk } = this.checkJwk(jwk);
    const kid = randomToken(16);
    await tx.apiCredential.create({
      data: { apiClientId: apiClient.id, kind: "public_key", kid, publicJwk, generation: 1 },
    });
    return { kid, alg, publicJwk };
  }

  /** Rotación de una clave pública: alta de la nueva y la vieja vale hasta `graceUntil`. */
  async rotatePublicKey(
    tx: Tx,
    credential: ApiCredential,
    apiClient: ApiClient,
    jwk: unknown,
    graceSeconds: number,
  ): Promise<RegisteredPublicKey> {
    if (credential.kind !== "public_key" || credential.status !== "active") {
      throw new ConflictException();
    }
    this.checkJwk(jwk); // antes de tocar la clave vigente
    const moved = await tx.apiCredential.updateMany({
      where: { id: credential.id, status: "active", graceUntil: null },
      data:
        graceSeconds > 0
          ? { graceUntil: this.graceUntil(graceSeconds) }
          : { status: "revoked", graceUntil: this.clock.nowDate() },
    });
    if (moved.count !== 1) throw new ConflictException();
    const next = await this.registerPublicKey(tx, apiClient, jwk);
    await tx.apiCredential.updateMany({
      where: { kid: next.kid },
      data: { generation: credential.generation + 1 },
    });
    return next;
  }
}
