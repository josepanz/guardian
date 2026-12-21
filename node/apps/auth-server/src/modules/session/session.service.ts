// Sesiones de usuario (`sid` de los tokens). Patrón: servicio de ciclo de vida — alta con TTL
// absoluto del cliente y revocación en cascada: revocar una sesión revoca sus refresh tokens, así
// que ningún access token ligado a ella pasa la introspección ni userinfo.
import { Injectable } from "@nestjs/common";
import type { Prisma, Session } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { acrFromAmr } from "../mfa/acr";
import { WebhookEventsService } from "../webhooks/webhook-events.service";

export interface NewSession {
  readonly tenantId: string;
  readonly userId: string;
  /** `Client.id` interno. */
  readonly clientId: string;
  readonly amr: readonly string[];
  readonly ttlSeconds: number;
  /** Instante de la autenticación original (SSO); por defecto, ahora. */
  readonly authTime?: Date;
}

/**
 * Por qué se revocó la sesión (payload de `session.revoked`): `user` la persona desde su cuenta,
 * `admin` un administrador (baja o desactivación), `logout` cierre de sesión, `reuse_detected`
 * reuso de un código o de un refresh token, `password_changed` cambio o reset de contraseña,
 * `token_revoked` revocación RFC 7009 de un refresh token, `consent_denied` denegó el consentimiento,
 * `federation_revoked` el IdP federado avisó que la persona revocó el consentimiento o borró su cuenta.
 */
export type SessionRevokeReason =
  | "user"
  | "admin"
  | "logout"
  | "reuse_detected"
  | "password_changed"
  | "token_revoked"
  | "consent_denied"
  | "federation_revoked";

@Injectable()
export class SessionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly events: WebhookEventsService,
  ) {}

  /**
   * Evento `session.revoked` por cada sesión que ESTA llamada revocó, en la misma transacción
   * (outbox). Solo ids públicos: nunca IP, user-agent ni tokens.
   */
  private async emitRevoked(
    tx: Prisma.TransactionClient,
    sessions: readonly Session[],
    reason: SessionRevokeReason,
    at: Date,
  ): Promise<void> {
    if (sessions.length === 0) return;
    const users = new Map(
      (
        await tx.user.findMany({
          where: { id: { in: [...new Set(sessions.map((s) => s.userId))] } },
        })
      ).map((u) => [u.id, u.publicId]),
    );
    const clientIds = [
      ...new Set(sessions.flatMap((s) => (s.clientId === null ? [] : [s.clientId]))),
    ];
    const clients = new Map(
      (clientIds.length === 0
        ? []
        : await tx.client.findMany({ where: { id: { in: clientIds } } })
      ).map((c) => [c.id, c.clientId]),
    );
    for (const s of sessions) {
      const userId = users.get(s.userId);
      if (userId === undefined) continue;
      const clientId = s.clientId === null ? undefined : clients.get(s.clientId);
      await this.events.emit(tx, {
        tenantId: s.tenantId,
        type: "session.revoked",
        subject: userId,
        data: {
          sessionId: s.publicId,
          userId,
          ...(clientId === undefined ? {} : { clientId }),
          reason,
          at: at.toISOString(),
        },
      });
    }
  }

  create(input: NewSession): Promise<Session> {
    const now = this.clock.nowDate();
    return this.prisma.session.create({
      data: {
        tenantId: input.tenantId,
        userId: input.userId,
        clientId: input.clientId,
        amr: [...input.amr],
        acr: acrFromAmr(input.amr),
        authTime: input.authTime ?? now,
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
  async revoke(sessionId: string, reason: SessionRevokeReason): Promise<void> {
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      const live = await tx.session.findMany({ where: { id: sessionId, revokedAt: null } });
      await tx.session.updateMany({
        where: { id: sessionId, revokedAt: null },
        data: { revokedAt: now },
      });
      await this.emitRevoked(tx, live, reason, now);
      await tx.refreshToken.updateMany({
        where: { sessionId, revokedAt: null },
        data: { revokedAt: now },
      });
    });
  }

  /**
   * Revoca las sesiones vivas del usuario salvo la indicada (`publicId`, la actual) y todas sus
   * sesiones de navegador (SSO); sus refresh tokens se revocan en cascada. Devuelve cuántas.
   */
  async revokeOthersForUser(
    userId: string,
    exceptPublicId: string,
    reason: SessionRevokeReason,
  ): Promise<number> {
    const now = this.clock.nowDate();
    return this.prisma.$transaction(async (tx) => {
      const live = (await tx.session.findMany({ where: { userId, revokedAt: null } })).filter(
        (s) => s.publicId !== exceptPublicId,
      );
      const ids = live.map((s) => s.id);
      if (ids.length > 0) {
        await tx.session.updateMany({ where: { id: { in: ids } }, data: { revokedAt: now } });
        await this.emitRevoked(tx, live, reason, now);
        await tx.refreshToken.updateMany({
          where: { sessionId: { in: ids }, revokedAt: null },
          data: { revokedAt: now },
        });
      }
      await tx.ssoSession.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: now },
      });
      return ids.length;
    });
  }

  /**
   * Revoca TODAS las sesiones del usuario (OAuth y de navegador) y los refresh tokens de ellas:
   * cambio de contraseña o reset. Atómico en una transacción.
   */
  async revokeAllForUser(userId: string, reason: SessionRevokeReason): Promise<number> {
    const now = this.clock.nowDate();
    return this.prisma.$transaction(async (tx) => {
      const live = await tx.session.findMany({ where: { userId, revokedAt: null } });
      const ids = live.map((s) => s.id);
      if (ids.length > 0) {
        await tx.session.updateMany({ where: { id: { in: ids } }, data: { revokedAt: now } });
        await this.emitRevoked(tx, live, reason, now);
        await tx.refreshToken.updateMany({
          where: { sessionId: { in: ids }, revokedAt: null },
          data: { revokedAt: now },
        });
      }
      await tx.ssoSession.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: now },
      });
      return ids.length;
    });
  }
}
