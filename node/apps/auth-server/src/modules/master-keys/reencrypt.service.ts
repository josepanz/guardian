// Re-cifrado y uso de una versión de master key. Patrón: job idempotente sobre un registro de
// almacenes — cada almacén sabe leer, re-cifrar (GEE-1 o GKB-1) y guardar con compare-and-set, así
// que correr el job dos veces, o dos pods a la vez, es seguro. Cubre TODO lo cifrado con la master
// key: secretos de fuentes de identidad, factores MFA, secretos de captcha en modo gateway, claves
// privadas de firma (GKB-1) y secretos de proveedores de notificación (GKB-1).
// Lo que NO se puede re-cifrar (hashes y MAC atados a la versión: secretos de cliente, API
// credentials, sitios de captcha, tokens y sesiones) se cuenta como uso "vivo": mientras exista,
// la versión no se retira. Nunca se registra ni se devuelve material, solo conteos.
import { Injectable, Logger } from "@nestjs/common";
import {
  type GkbHeader,
  type GkbOperation,
  reencrypt,
  unwrapKey,
  wrapKey,
} from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { SOURCE_SECRET_CONTEXT } from "../identity/source-secret.service";
import { GATEWAY_SECRET_CONTEXT } from "../captcha/captcha-site.service";
import { MFA_SECRET_CONTEXT } from "../mfa/secret-box.service";
import { providerKid } from "../notifications/provider-secret.service";

const BATCH = 200;
const ACTOR = "system:master-key-reencrypt";

export type Counts = Readonly<Record<string, number>>;

export interface ReencryptReport {
  /** Registros re-cifrados a la versión activa, por almacén. */
  readonly rewritten: Counts;
  /** Registros que no se pudieron re-cifrar (ilegibles, vencidos), por almacén. */
  readonly failed: Counts;
}

export interface VersionUsage {
  /** Blobs cifrados todavía en esa versión (re-cifrables), por almacén. */
  readonly blobs: Counts;
  /** Credenciales y tokens vivos atados a esa versión (no re-cifrables), por almacén. */
  readonly live: Counts;
}

interface BlobRow {
  readonly id: string;
  readonly blob: string;
  /** Solo GKB-1: el `kid` esperado del bloque. */
  readonly kid?: string;
  readonly recordId: string;
}

interface BlobStore {
  readonly name: string;
  readonly kind: "gee" | "gkb";
  readonly context?: string;
  /** Página de filas con blob, por `id` ascendente, después de `after`. */
  page(after: string | undefined): Promise<readonly BlobRow[]>;
  /** Compare-and-set: guarda `next` solo si la fila sigue con `previous`. */
  save(row: BlobRow, next: string, version: number): Promise<boolean>;
}

const USAGE_OPERATION: Readonly<Record<string, Exclude<GkbOperation, "export">>> = {
  sign: "sign",
  verify: "verify",
  encrypt: "encrypt",
  decrypt: "decrypt",
  wrap: "wrap",
  unwrap: "unwrap",
  derive: "derive",
};

const geeVersionOf = (blob: string): number | undefined => {
  const v = /^gee1\.([1-9][0-9]{0,9})\./.exec(blob)?.[1];
  return v === undefined ? undefined : Number(v);
};

@Injectable()
export class MasterKeyReencryptService {
  private readonly logger = new Logger(MasterKeyReencryptService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  private stores(): readonly BlobStore[] {
    const p = this.prisma;
    return [
      {
        name: "identity_source.secret_ciphertext",
        kind: "gee",
        context: SOURCE_SECRET_CONTEXT,
        page: async (after) =>
          (
            await p.identitySource.findMany({
              where: { secretCiphertext: { not: null }, ...(after ? { id: { gt: after } } : {}) },
              orderBy: { id: "asc" },
              take: BATCH,
              select: { id: true, secretCiphertext: true },
            })
          ).map((r) => ({ id: r.id, blob: r.secretCiphertext ?? "", recordId: r.id })),
        save: async (row, next) =>
          (
            await p.identitySource.updateMany({
              where: { id: row.id, secretCiphertext: row.blob },
              data: { secretCiphertext: next },
            })
          ).count === 1,
      },
      {
        name: "mfa_factor.secret_ciphertext",
        kind: "gee",
        context: MFA_SECRET_CONTEXT,
        page: async (after) =>
          (
            await p.mfaFactor.findMany({
              where: { secretCiphertext: { not: null }, ...(after ? { id: { gt: after } } : {}) },
              orderBy: { id: "asc" },
              take: BATCH,
              select: { id: true, secretCiphertext: true },
            })
          ).map((r) => ({ id: r.id, blob: r.secretCiphertext ?? "", recordId: r.id })),
        save: async (row, next) =>
          (
            await p.mfaFactor.updateMany({
              where: { id: row.id, secretCiphertext: row.blob },
              data: { secretCiphertext: next },
            })
          ).count === 1,
      },
      {
        name: "captcha_site.gateway_secret",
        kind: "gee",
        context: GATEWAY_SECRET_CONTEXT,
        page: async (after) =>
          (
            await p.captchaSite.findMany({
              where: { gatewaySecret: { not: null }, ...(after ? { id: { gt: after } } : {}) },
              orderBy: { id: "asc" },
              take: BATCH,
              select: { id: true, gatewaySecret: true },
            })
          ).map((r) => ({ id: r.id, blob: r.gatewaySecret ?? "", recordId: r.id })),
        save: async (row, next) =>
          (
            await p.captchaSite.updateMany({
              where: { id: row.id, gatewaySecret: row.blob },
              data: { gatewaySecret: next },
            })
          ).count === 1,
      },
      {
        name: "signing_key.private_key_block",
        kind: "gkb",
        page: async (after) =>
          (
            await p.signingKey.findMany({
              where: { state: { not: "retired" }, ...(after ? { id: { gt: after } } : {}) },
              orderBy: { id: "asc" },
              take: BATCH,
              select: { id: true, kid: true, privateKeyBlock: true },
            })
          ).map((r) => ({ id: r.id, blob: r.privateKeyBlock, kid: r.kid, recordId: r.id })),
        save: async (row, next, version) =>
          (
            await p.signingKey.updateMany({
              where: { id: row.id, privateKeyBlock: row.blob },
              data: { privateKeyBlock: next, masterKeyVersion: version },
            })
          ).count === 1,
      },
      {
        name: "notification_provider.secret_block",
        kind: "gkb",
        page: async (after) =>
          (
            await p.notificationProvider.findMany({
              where: { secretBlock: { not: null }, ...(after ? { id: { gt: after } } : {}) },
              orderBy: { id: "asc" },
              take: BATCH,
              select: { id: true, publicId: true, secretBlock: true },
            })
          ).map((r) => ({
            id: r.id,
            blob: r.secretBlock ?? "",
            kid: providerKid(r.publicId),
            recordId: r.id,
          })),
        save: async (row, next) =>
          (
            await p.notificationProvider.updateMany({
              where: { id: row.id, secretBlock: row.blob },
              data: { secretBlock: next },
            })
          ).count === 1,
      },
    ];
  }

  /** Versión con la que está sellado un blob, o `undefined` si no se puede determinar. */
  private versionOf(store: BlobStore, row: BlobRow): number | undefined {
    if (store.kind === "gee") return geeVersionOf(row.blob);
    try {
      const wrapped = unwrapKey(this.keys.ring, row.blob);
      try {
        return wrapped.header.version;
      } finally {
        wrapped.destroy(ACTOR, this.clock.nowSeconds());
      }
    } catch {
      return undefined;
    }
  }

  /** Re-envuelve un bloque GKB-1 con la versión activa (mismo header salvo la versión). */
  private rewrapBlock(row: BlobRow): string {
    const ring = this.keys.ring;
    const now = this.clock.nowSeconds();
    const wrapped = unwrapKey(ring, row.blob);
    try {
      if (row.kid !== undefined && wrapped.header.kid !== row.kid) throw new Error("KID_MISMATCH");
      const header = wrapped.header;
      const op =
        USAGE_OPERATION[header.usage] ??
        (header.mode === "verify-only" ? "mac-verify" : "mac-generate");
      return wrapped.withKey(op, { now, actor: ACTOR }, (material) => {
        const next: GkbHeader = { ...header, version: ring.activeVersion() };
        return wrapKey(ring, next, material);
      });
    } finally {
      wrapped.destroy(ACTOR, now);
    }
  }

  /** Lleva todo lo cifrado a la versión `active`. Idempotente. */
  async run(): Promise<ReencryptReport> {
    const target = this.keys.ring.activeVersion();
    const rewritten: Record<string, number> = {};
    const failed: Record<string, number> = {};
    for (const store of this.stores()) {
      rewritten[store.name] = 0;
      failed[store.name] = 0;
      let after: string | undefined;
      for (;;) {
        const rows = await store.page(after);
        for (const row of rows) {
          if (this.versionOf(store, row) === target) continue;
          try {
            const next =
              store.kind === "gee"
                ? reencrypt(this.keys.ring, {
                    blob: row.blob,
                    context: store.context ?? "",
                    recordId: row.recordId,
                  })
                : this.rewrapBlock(row);
            if (next !== row.blob && (await store.save(row, next, target))) {
              rewritten[store.name] = (rewritten[store.name] ?? 0) + 1;
            }
          } catch {
            failed[store.name] = (failed[store.name] ?? 0) + 1;
          }
        }
        if (rows.length < BATCH) break;
        after = rows.at(-1)?.id;
      }
    }
    this.logger.log(
      `Re-cifrado a la versión ${String(target)}: ${JSON.stringify({ rewritten, failed })}`,
    );
    return { rewritten, failed };
  }

  /** Qué sigue atado a `version`: blobs re-cifrables y credenciales o tokens vivos. */
  async usageOf(version: number): Promise<VersionUsage> {
    const blobs: Record<string, number> = {};
    for (const store of this.stores()) {
      blobs[store.name] = 0;
      let after: string | undefined;
      for (;;) {
        const rows = await store.page(after);
        for (const row of rows) {
          if (this.versionOf(store, row) === version)
            blobs[store.name] = (blobs[store.name] ?? 0) + 1;
        }
        if (rows.length < BATCH) break;
        after = rows.at(-1)?.id;
      }
    }
    const now = this.clock.nowDate();
    const p = this.prisma;
    const alive = { expiresAt: { gt: now } };
    const live: Record<string, number> = {
      client_secret: await p.clientSecret.count({
        where: {
          masterKeyVersion: version,
          status: "active",
          OR: [{ expiresAt: null }, alive],
        },
      }),
      api_credential: await p.apiCredential.count({
        where: {
          masterKeyVersion: version,
          status: "active",
          OR: [{ expiresAt: null }, alive],
        },
      }),
      captcha_site: await p.captchaSite.count({
        where: { masterKeyVersion: version, deletedAt: null },
      }),
      refresh_token: await p.refreshToken.count({
        where: { masterKeyVersion: version, usedAt: null, revokedAt: null, ...alive },
      }),
      authorization_code: await p.authorizationCode.count({
        where: { masterKeyVersion: version, usedAt: null, ...alive },
      }),
      otp_challenge: await p.otpChallenge.count({
        where: { masterKeyVersion: version, consumedAt: null, ...alive },
      }),
      user_token: await p.userToken.count({
        where: { masterKeyVersion: version, usedAt: null, ...alive },
      }),
      sso_session: await p.ssoSession.count({
        where: { masterKeyVersion: version, revokedAt: null, ...alive },
      }),
      federation_transaction: await p.federationTransaction.count({
        where: { masterKeyVersion: version, usedAt: null, ...alive },
      }),
    };
    return { blobs, live };
  }
}
