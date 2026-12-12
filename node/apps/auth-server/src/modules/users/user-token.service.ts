// Tokens de un solo uso para verificación de email y reset de contraseña. Patrón: servicio de
// ciclo de vida sobre `OpaqueTokenService` — el valor (256 bits CSPRNG) solo viaja por el canal de
// notificación; en la base queda su HMAC con clave. El consumo es atómico
// (`updateMany where usedAt is null`): dos usos concurrentes, solo uno gana. Vencido, usado o
// inexistente es indistinguible hacia afuera.
import { Inject, Injectable } from "@nestjs/common";
import type { UserTokenPurpose } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";

const KIND = {
  email_verification: "email-verification",
  password_reset: "password-reset",
} as const;

export interface ConsumedToken {
  readonly userId: string;
  readonly tenantId: string;
}

@Injectable()
export class UserTokenService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
  ) {}

  private ttlSeconds(purpose: UserTokenPurpose): number {
    return purpose === "email_verification"
      ? this.config.userTokens.emailVerificationTtlSeconds
      : this.config.userTokens.passwordResetTtlSeconds;
  }

  /** Emite un token nuevo e invalida los pendientes del mismo propósito del usuario. */
  async issue(tenantId: string, userId: string, purpose: UserTokenPurpose): Promise<string> {
    const token = this.opaque.generate();
    const { hash, version } = this.opaque.hashForStorage(KIND[purpose], token);
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.userToken.updateMany({
        where: { userId, purpose, usedAt: null },
        data: { usedAt: now },
      });
      await tx.userToken.create({
        data: {
          tenantId,
          userId,
          purpose,
          tokenHash: hash,
          masterKeyVersion: version,
          expiresAt: new Date(now.getTime() + this.ttlSeconds(purpose) * 1000),
        },
      });
    });
    return token;
  }

  /** Lee un token vivo SIN consumirlo (para validar antes de gastarlo). */
  async peek(
    tenantId: string,
    purpose: UserTokenPurpose,
    token: string,
  ): Promise<ConsumedToken | null> {
    const now = this.clock.nowDate();
    const hashes = this.opaque.candidates(KIND[purpose], token).map((c) => c.hash);
    const row = await this.prisma.userToken.findFirst({
      where: { tokenHash: { in: hashes }, purpose, tenantId, usedAt: null },
    });
    return row === null || row.expiresAt.getTime() <= now.getTime()
      ? null
      : { userId: row.userId, tenantId: row.tenantId };
  }

  /** Consume el token (un solo uso). `null` si no existe, venció, ya se usó o es de otro tenant. */
  async consume(
    tenantId: string,
    purpose: UserTokenPurpose,
    token: string,
  ): Promise<ConsumedToken | null> {
    const now = this.clock.nowDate();
    const hashes = this.opaque.candidates(KIND[purpose], token).map((c) => c.hash);
    const row = await this.prisma.userToken.findFirst({
      where: { tokenHash: { in: hashes }, purpose, tenantId },
    });
    if (row === null || row.expiresAt.getTime() <= now.getTime()) return null;
    const claimed = await this.prisma.userToken.updateMany({
      where: { id: row.id, usedAt: null },
      data: { usedAt: now },
    });
    return claimed.count === 1 ? { userId: row.userId, tenantId: row.tenantId } : null;
  }
}
