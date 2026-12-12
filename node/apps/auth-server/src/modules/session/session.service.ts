// Sesiones de usuario (`sid` de los tokens). Patrón: servicio de ciclo de vida — alta con TTL
// absoluto del cliente y revocación en cascada: revocar una sesión revoca sus refresh tokens, así
// que ningún access token ligado a ella pasa la introspección ni userinfo.
import { Injectable } from "@nestjs/common";
import type { Session } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

export interface NewSession {
  readonly tenantId: string;
  readonly userId: string;
  /** `Client.id` interno. */
  readonly clientId: string;
  readonly amr: readonly string[];
  readonly ttlSeconds: number;
}

@Injectable()
export class SessionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  create(input: NewSession): Promise<Session> {
    const now = this.clock.nowDate();
    return this.prisma.session.create({
      data: {
        tenantId: input.tenantId,
        userId: input.userId,
        clientId: input.clientId,
        amr: [...input.amr],
        authTime: now,
        lastSeenAt: now,
        expiresAt: new Date(now.getTime() + input.ttlSeconds * 1000),
      },
    });
  }

  /** Sesión viva (no revocada ni vencida) por su `publicId` (el `sid` del token). */
  async findActive(publicId: string, tenantId?: string): Promise<Session | null> {
    const session = await this.prisma.session.findFirst({
      where: { publicId, revokedAt: null, ...(tenantId === undefined ? {} : { tenantId }) },
    });
    if (session === null || session.expiresAt.getTime() <= this.clock.nowDate().getTime()) {
      return null;
    }
    return session;
  }

  /** Revoca la sesión y todos sus refresh tokens (atómico en una transacción). */
  async revoke(sessionId: string): Promise<void> {
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.session.updateMany({
        where: { id: sessionId, revokedAt: null },
        data: { revokedAt: now },
      });
      await tx.refreshToken.updateMany({
        where: { sessionId, revokedAt: null },
        data: { revokedAt: now },
      });
    });
  }
}
