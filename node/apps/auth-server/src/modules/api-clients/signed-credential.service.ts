// Resolución de la clave de verificación GRS-1 (modo `signed`) para un `kid`. Patrón: adapter del
// `GrsKeyResolver` del core sobre la base.
//   GAK-1  : la clave HMAC sale de recalcular el `secret` (operación `validate`) y derivar
//            `K_sig` (`apiKeySigningKey`); con gracia también se ofrece la generación anterior.
//   GAK-1A : la clave pública registrada (ES256, Ed25519 o ML-DSA-65).
// El algoritmo sale de la credencial registrada, nunca del request (lo hace cumplir el core).
// Una versión de master key `retired` o una credencial vencida/revocada no devuelve claves.
import { Injectable } from "@nestjs/common";
import type { ApiClient, ApiCredential, ClientProfile } from "@prisma/client";
import { apiKeySigningKey, deriveApiKeySecret, type GrsVerifyKey } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { parsePublicJwk } from "./signed-keys";

export interface SignedCandidate {
  readonly credential: ApiCredential;
  readonly apiClient: ApiClient;
  readonly profile: ClientProfile | null;
  readonly tenantPublicId: string;
  /** Claves a probar, de la más nueva a la más vieja (generación anterior solo dentro de la gracia). */
  readonly keys: readonly GrsVerifyKey[];
}

@Injectable()
export class SignedCredentialService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keyRing: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  async resolve(kid: string): Promise<SignedCandidate | undefined> {
    const credential = await this.prisma.apiCredential.findFirst({
      where: { kid, status: "active" },
    });
    if (credential === null || !["api_key_derived", "public_key"].includes(credential.kind)) {
      return undefined;
    }
    const now = this.clock.nowDate().getTime();
    if (credential.expiresAt !== null && credential.expiresAt.getTime() <= now) return undefined;
    const apiClient = await this.prisma.apiClient.findFirst({
      where: { id: credential.apiClientId, deletedAt: null },
    });
    if (apiClient === null) return undefined;
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: apiClient.tenantId, status: "active", deletedAt: null },
    });
    if (tenant === null) return undefined;
    const profile =
      apiClient.profileId === null
        ? null
        : await this.prisma.clientProfile.findFirst({ where: { id: apiClient.profileId } });
    const keys =
      credential.kind === "public_key"
        ? this.publicKeys(credential, now)
        : this.derivedKeys(credential, apiClient, tenant.publicId, now);
    return keys.length === 0
      ? undefined
      : { credential, apiClient, profile, tenantPublicId: tenant.publicId, keys };
  }

  private publicKeys(credential: ApiCredential, now: number): GrsVerifyKey[] {
    // En una rotación de clave pública, la anterior vale hasta `graceUntil`.
    if (credential.graceUntil !== null && credential.graceUntil.getTime() <= now) return [];
    try {
      return [parsePublicJwk(credential.publicJwk).key];
    } catch {
      return [];
    }
  }

  private derivedKeys(
    credential: ApiCredential,
    apiClient: ApiClient,
    tenant: string,
    now: number,
  ): GrsVerifyKey[] {
    const ring = this.keyRing.ring;
    const { kid, env, masterKeyVersion: version } = credential;
    if (kid === null || env === null || version === null) return [];
    const state = ring.stateOf(version);
    if (state === undefined || state === "retired") return [];
    const generations = [credential.generation];
    if (
      credential.generation > 1 &&
      credential.graceUntil !== null &&
      credential.graceUntil.getTime() > now
    ) {
      generations.push(credential.generation - 1);
    }
    return generations.map((generation) => {
      const secret = deriveApiKeySecret(
        ring,
        { version, tenant, client: apiClient.clientId, generation },
        kid,
        env,
      );
      return { alg: "hmac" as const, key: apiKeySigningKey(secret) };
    });
  }
}
