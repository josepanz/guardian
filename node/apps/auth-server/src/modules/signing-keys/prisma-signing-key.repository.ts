// Implementación Prisma del repositorio de claves. El lock es `pg_try_advisory_xact_lock` dentro
// de una transacción interactiva: se libera solo al terminar y es seguro con pools de conexiones
// (a diferencia del lock de sesión). El id está documentado en core/prisma/advisory-locks.ts.
import { Injectable } from "@nestjs/common";
import { Prisma, type SigningKey } from "@prisma/client";
import { ADVISORY_LOCKS } from "../../core/prisma/advisory-locks";
import { PrismaService } from "../../core/prisma/prisma.service";
import type { KeyAlgorithm, KeyFamily, PublicSigningJwk } from "./key-material";
import {
  type LockResult,
  type NewSigningKey,
  type SigningKeyRecord,
  SigningKeyRepository,
  type SigningKeyStore,
} from "./signing-key.repository";

// La generación de RSA y el desenvuelto pueden tardar más que el timeout por defecto (5 s).
const ROTATION_TX_TIMEOUT_MS = 20_000;

type Db = Pick<PrismaService, "signingKey">;

function isPublicJwk(v: Prisma.JsonValue): v is Prisma.JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// El enum de Prisma no admite guiones: `ML_DSA_65` se mapea a `ML-DSA-65` en la base.
function fromDbAlg(alg: SigningKey["alg"]): KeyAlgorithm {
  if (alg === "EdDSA") throw new Error("SIGNING_KEY_CORRUPT");
  return alg === "ML_DSA_65" ? "ML-DSA-65" : alg;
}

function toDbAlg(alg: KeyAlgorithm): SigningKey["alg"] {
  return alg === "ML-DSA-65" ? "ML_DSA_65" : alg;
}

/** Filtro de familia: la PQ es ML-DSA-65; la clásica, todo lo demás. */
function familyWhere(family: KeyFamily): Prisma.SigningKeyWhereInput {
  return family === "pq" ? { alg: "ML_DSA_65" } : { alg: { not: "ML_DSA_65" } };
}

function toRecord(row: SigningKey): SigningKeyRecord {
  if (!isPublicJwk(row.publicJwk)) throw new Error("SIGNING_KEY_CORRUPT");
  return {
    id: row.id,
    kid: row.kid,
    alg: fromDbAlg(row.alg),
    state: row.state,
    // La columna solo la escribe este repositorio con la forma de PublicSigningJwk.
    publicJwk: row.publicJwk as unknown as PublicSigningJwk,
    privateKeyBlock: row.privateKeyBlock,
    masterKeyVersion: row.masterKeyVersion,
    activatedAt: row.activatedAt,
    publishedAt: row.publishedAt,
    retiredAt: row.retiredAt,
    verifyUntil: row.verifyUntil,
  };
}

function storeOver(db: Db): SigningKeyStore {
  return {
    async findActive(family) {
      const row = await db.signingKey.findFirst({
        where: { state: "active", ...familyWhere(family) },
        orderBy: { activatedAt: "desc" },
      });
      return row === null ? null : toRecord(row);
    },
    async findPending(family) {
      const row = await db.signingKey.findFirst({
        where: { state: "pending", ...familyWhere(family) },
        orderBy: { activatedAt: "desc" },
      });
      return row === null ? null : toRecord(row);
    },
    async insert(key: NewSigningKey) {
      const row = await db.signingKey.create({
        data: {
          kid: key.kid,
          alg: toDbAlg(key.alg),
          state: key.state,
          publicJwk: key.publicJwk,
          privateKeyBlock: key.privateKeyBlock,
          masterKeyVersion: key.masterKeyVersion,
          activatedAt: key.activatedAt,
          publishedAt: key.publishedAt,
        },
      });
      return toRecord(row);
    },
    async activate(id, activatedAt) {
      await db.signingKey.update({ where: { id }, data: { state: "active", activatedAt } });
    },
    async retire(id, retiredAt, verifyUntil) {
      await db.signingKey.update({
        where: { id },
        data: { state: "retired", retiredAt, verifyUntil },
      });
    },
    async findByKid(kid) {
      const row = await db.signingKey.findFirst({ where: { kid } });
      return row === null ? null : toRecord(row);
    },
    async endVerification(id, verifyUntil) {
      await db.signingKey.update({ where: { id }, data: { verifyUntil } });
    },
  };
}

@Injectable()
export class PrismaSigningKeyRepository extends SigningKeyRepository {
  constructor(private readonly prisma: PrismaService) {
    super();
  }

  findActive(family: KeyFamily): Promise<SigningKeyRecord | null> {
    return storeOver(this.prisma).findActive(family);
  }

  findPending(family: KeyFamily): Promise<SigningKeyRecord | null> {
    return storeOver(this.prisma).findPending(family);
  }

  insert(key: NewSigningKey): Promise<SigningKeyRecord> {
    return storeOver(this.prisma).insert(key);
  }

  activate(id: string, activatedAt: Date): Promise<void> {
    return storeOver(this.prisma).activate(id, activatedAt);
  }

  retire(id: string, retiredAt: Date, verifyUntil: Date): Promise<void> {
    return storeOver(this.prisma).retire(id, retiredAt, verifyUntil);
  }

  findByKid(kid: string): Promise<SigningKeyRecord | null> {
    return storeOver(this.prisma).findByKid(kid);
  }

  endVerification(id: string, verifyUntil: Date): Promise<void> {
    return storeOver(this.prisma).endVerification(id, verifyUntil);
  }

  async listAll(limit: number): Promise<SigningKeyRecord[]> {
    const rows = await this.prisma.signingKey.findMany({
      orderBy: { activatedAt: "desc" },
      take: limit,
    });
    return rows.map(toRecord);
  }

  async listPublishable(now: Date): Promise<SigningKeyRecord[]> {
    const rows = await this.prisma.signingKey.findMany({
      where: {
        OR: [
          { state: "active" },
          { state: "pending" },
          { state: "retired", verifyUntil: { gt: now } },
        ],
      },
      orderBy: { activatedAt: "desc" },
    });
    // Activa primero, después la pendiente y al final las retiradas (más nuevas primero).
    const rank = { active: 0, pending: 1, retired: 2 } as const;
    return rows.map(toRecord).sort((a, b) => rank[a.state] - rank[b.state]);
  }

  async withRotationLock<T>(fn: (store: SigningKeyStore) => Promise<T>): Promise<LockResult<T>> {
    return this.prisma.$transaction(
      async (tx): Promise<LockResult<T>> => {
        const rows = await tx.$queryRaw<{ locked: boolean }[]>(
          Prisma.sql`SELECT pg_try_advisory_xact_lock(${ADVISORY_LOCKS.SIGNING_KEY_ROTATION}::bigint) AS locked`,
        );
        if (rows[0]?.locked !== true) return { acquired: false };
        return { acquired: true, value: await fn(storeOver(tx)) };
      },
      { timeout: ROTATION_TX_TIMEOUT_MS },
    );
  }
}
