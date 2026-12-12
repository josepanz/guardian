// Store de refresh tokens sobre Prisma para `rotateRefreshToken` del core. Patrón: adapter del
// `RefreshStore` — `markUsed` es la sentencia condicional atómica (`updateMany where usedAt is
// null and revokedAt is null`): si afecta 0 filas el token ya se usó (o se revocó) y el core
// revoca la familia. No corre dentro de una transacción a propósito: la revocación por reuso no
// debe deshacerse con el rechazo.
import type { RefreshRecord, RefreshStore } from "@josepanz/guardian-core";
import type { PrismaService } from "../../core/prisma/prisma.service";

export interface RefreshInsertContext {
  readonly tenantId: string;
  readonly sessionId: string;
  readonly clientId: string;
  readonly scope: string;
  readonly audience: string | null;
  readonly dpopJkt: string | null;
  readonly version: number;
  readonly expiresAt: Date;
  /** Alta de la sesión en segundos Unix (TTL absoluto). */
  readonly sessionCreatedAt: number;
  /** Instante de la rotación (reloj inyectado). */
  readonly now: Date;
}

export class PrismaRefreshStore implements RefreshStore {
  constructor(
    private readonly prisma: PrismaService,
    private readonly ctx: RefreshInsertContext,
  ) {}

  async get(hash: string): Promise<RefreshRecord | undefined> {
    const row = await this.prisma.refreshToken.findFirst({ where: { tokenHash: hash } });
    if (row === null) return undefined;
    return {
      family: row.familyId,
      createdAt: this.ctx.sessionCreatedAt,
      lastUsedAt: Math.floor(row.createdAt.getTime() / 1000),
    };
  }

  async isFamilyRevoked(family: string): Promise<boolean> {
    const revoked = await this.prisma.refreshToken.count({
      where: { familyId: family, revokedAt: { not: null } },
    });
    return revoked > 0;
  }

  async markUsed(hash: string, now: number): Promise<boolean> {
    const res = await this.prisma.refreshToken.updateMany({
      where: { tokenHash: hash, usedAt: null, revokedAt: null },
      data: { usedAt: new Date(now * 1000) },
    });
    return res.count === 1;
  }

  async revokeFamily(family: string): Promise<void> {
    await this.prisma.refreshToken.updateMany({
      where: { familyId: family, revokedAt: null },
      data: { revokedAt: this.ctx.now },
    });
  }

  async insert(hash: string, record: RefreshRecord): Promise<void> {
    await this.prisma.refreshToken.create({
      data: {
        tenantId: this.ctx.tenantId,
        sessionId: this.ctx.sessionId,
        clientId: this.ctx.clientId,
        familyId: record.family,
        tokenHash: hash,
        masterKeyVersion: this.ctx.version,
        scope: this.ctx.scope,
        audience: this.ctx.audience,
        dpopJkt: this.ctx.dpopJkt,
        expiresAt: this.ctx.expiresAt,
      },
    });
  }
}
