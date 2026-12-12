// Secreto `gcs1_` de un API Client (modos `basic` y `client_credentials`). Patrón: servicio de
// dominio sobre el core — la criptografía (CSPRNG, HMAC con clave) vive en `@josepanz/guardian-core`.
//   emitir     : 32 bytes de CSPRNG `gcs1_<b64u>`; se guarda SOLO `HMAC(SK("apikey-lookup", v, []), secret)`
//                (un secreto de 256 bits no necesita hash lento; en `basic` se calcula en cada request);
//   regenerar  : generación nueva; la anterior sigue válida hasta `graceUntil` (0 = revocada ya).
//                Atómico con `updateMany where secretGeneration = <leída>`: quien pierde recibe 409;
//   verificar  : recorre TODAS las generaciones vivas sin cortar en la primera coincidencia y compara
//                en tiempo constante (core); un cliente sin secretos igual gasta el HMAC (anti-enumeración).
// Si el cliente tiene cliente OAuth asociado, el mismo hash se replica en `client_secret` para que el
// token endpoint acepte el mismo secreto (una sola credencial para `basic` y `client_credentials`).
import { ConflictException, Injectable } from "@nestjs/common";
import type { ApiClient, ApiCredential, Prisma } from "@prisma/client";
import {
  clientSecretHash,
  clientSecretMatches,
  ctEqual,
  generateClientSecret,
  isClientSecretFormat,
} from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";

export const MAX_GRACE_SECONDS = 30 * 86_400;

export interface IssuedSecret {
  /** Valor en claro: se muestra UNA vez al alta o la regeneración. */
  readonly secret: string;
  readonly generation: number;
  readonly hint: string;
}

export interface SecretMatch {
  readonly matched: boolean;
  /** Segundos Unix hasta cuando vale la generación que coincidió (gracia), o `null`. */
  readonly validUntil: number | null;
}

type Tx = Prisma.TransactionClient;

@Injectable()
export class ClientSecretService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  /**
   * Emite una generación nueva dentro de la transacción `tx`. `graceSeconds` (0 a 30 días) fija
   * cuánto sigue valiendo la generación anterior; con 0 queda revocada de inmediato.
   */
  async issue(tx: Tx, apiClient: ApiClient, graceSeconds: number): Promise<IssuedSecret> {
    const now = this.clock.nowDate();
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const secret = generateClientSecret();
    const hash = clientSecretHash(ring, version, secret, "issue");
    const generation = apiClient.secretGeneration + 1;
    const bumped = await tx.apiClient.updateMany({
      where: { id: apiClient.id, secretGeneration: apiClient.secretGeneration },
      data: { secretGeneration: generation },
    });
    if (bumped.count !== 1) throw new ConflictException();

    // Solo la generación inmediata anterior tiene gracia; las más viejas se revocan ya (g-2 nunca vale).
    const previous = generation - 1;
    const revokeNow = { status: "revoked" as const, graceUntil: now };
    const supersede =
      graceSeconds > 0 ? { graceUntil: new Date(now.getTime() + graceSeconds * 1000) } : revokeNow;
    await tx.apiCredential.updateMany({
      where: {
        apiClientId: apiClient.id,
        kind: "secret",
        status: "active",
        generation: { lt: previous },
      },
      data: revokeNow,
    });
    await tx.apiCredential.updateMany({
      where: { apiClientId: apiClient.id, kind: "secret", status: "active", generation: previous },
      data: supersede,
    });
    const hint = secret.slice(-4);
    await tx.apiCredential.create({
      data: {
        apiClientId: apiClient.id,
        kind: "secret",
        masterKeyVersion: version,
        generation,
        lookupHash: hash,
        hint,
      },
    });
    if (apiClient.oauthClientId !== null) {
      const mirror = { clientId: apiClient.oauthClientId, status: "active" as const };
      await tx.clientSecret.updateMany({
        where: { ...mirror, generation: { lt: previous } },
        data: revokeNow,
      });
      await tx.clientSecret.updateMany({
        where: { ...mirror, generation: previous },
        data: supersede,
      });
      await tx.clientSecret.create({
        data: {
          clientId: apiClient.oauthClientId,
          secretHash: hash,
          masterKeyVersion: version,
          hint,
          generation,
        },
      });
    }
    return { secret, generation, hint };
  }

  /**
   * Compara el secreto presentado con todas las generaciones activas. Un cliente sin filas igual
   * gasta un HMAC, para que "no tiene secretos" y "secreto equivocado" cuesten lo mismo.
   */
  async verify(apiClientId: string, presented: string): Promise<SecretMatch> {
    const rows = await this.prisma.apiCredential.findMany({
      where: { apiClientId, kind: "secret", status: "active" },
    });
    if (!isClientSecretFormat(presented)) return { matched: false, validUntil: null };
    if (rows.length === 0) this.decoy(presented);
    return this.compare(rows, presented);
  }

  /** HMAC contra un valor señuelo: el costo de un `client_id` inexistente (anti-enumeración). */
  decoy(presented: string): void {
    const ring = this.keys.ring;
    const h = clientSecretHash(ring, ring.activeVersion(), presented, "validate");
    ctEqual(h, clientSecretHash(ring, ring.activeVersion(), "decoy", "validate"));
  }

  private compare(rows: readonly ApiCredential[], presented: string): SecretMatch {
    const now = this.clock.nowDate().getTime();
    let matched = false;
    let validUntil: number | null = null;
    // Se recorren todas las filas sin cortar en la primera coincidencia.
    for (const row of rows) {
      let hit = false;
      try {
        hit =
          row.masterKeyVersion !== null &&
          row.lookupHash !== null &&
          clientSecretMatches(this.keys.ring, row.masterKeyVersion, presented, row.lookupHash);
      } catch {
        hit = false; // versión de master key retirada o desconocida
      }
      const alive =
        (row.expiresAt === null || row.expiresAt.getTime() > now) &&
        (row.graceUntil === null || row.graceUntil.getTime() > now);
      if (hit && alive) {
        matched = true;
        validUntil = row.graceUntil === null ? null : Math.floor(row.graceUntil.getTime() / 1000);
      }
    }
    return { matched, validUntil };
  }
}
