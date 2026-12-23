// Fuente `internal`: usuarios en la propia base (email + contraseña Argon2id del core).
// Patrón: strategy. Seguridad (WORKPLAN §2.8): usuario inexistente se compara contra un hash
// señuelo (mismo costo, mismo resultado `ok:false`); lockout progresivo con backoff exponencial;
// rehash transparente cuando cambian los parámetros de Argon2id; vencimiento de contraseña solo si
// `PASSWORD_MAX_AGE_DAYS` > 0; nada de PII en logs.
import { Inject, Injectable } from "@nestjs/common";
import type { User } from "@prisma/client";
import {
  PasswordVerifier,
  configureLegacyVerification,
  hashPassword,
  needsRehash,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { LoginPolicyService } from "../login-policy/login-policy.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import type { IdentitySource, PasswordCredentials, SourceAuthResult } from "./identity-source";

const DAY_MS = 86_400_000;

export const MAX_PASSWORD_LENGTH = 128;

@Injectable()
export class InternalIdentitySource implements IdentitySource {
  readonly kind = "internal";
  private readonly verifier = new PasswordVerifier();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly policy: LoginPolicyService,
    private readonly events: WebhookEventsService,
  ) {
    // Limitador global de verificaciones de hashes heredados (importados): acota CPU y memoria.
    configureLegacyVerification({
      maxConcurrent: config.password.legacyHashMaxConcurrency,
      maxWaitMs: config.password.legacyHashMaxWaitMs,
    });
  }

  async authenticate(c: PasswordCredentials): Promise<SourceAuthResult> {
    const email = c.email.trim().toLowerCase();
    const user = await this.prisma.user.findFirst({
      where: { tenantId: c.tenantId, email, deletedAt: null },
    });
    const credential =
      user === null
        ? null
        : await this.prisma.userCredential.findFirst({ where: { userId: user.id } });
    // Siempre se verifica (hash real o señuelo): el tiempo no revela si la cuenta existe.
    const tooLong = c.password.length > MAX_PASSWORD_LENGTH;
    const outcome = await this.verifier.verifyOutcome(
      tooLong ? undefined : credential?.passwordHash,
      tooLong ? "" : c.password,
    );
    // Servidor saturado de verificaciones heredadas: el mismo resultado genérico que una clave mala,
    // pero sin sumar un fallo (una ráfaga ajena no puede bloquear la cuenta).
    if (outcome === "busy") return { ok: false };
    const valid = outcome === "valid";
    if (user === null || credential === null) return { ok: false };

    const now = this.clock.nowDate();
    const locked = user.lockedUntil !== null && user.lockedUntil.getTime() > now.getTime();
    if (user.status !== "active" || locked) return { ok: false };
    if (!valid) {
      await this.registerFailure(user, user.failedLoginCount + 1, now);
      return { ok: false };
    }
    const maxAge = this.config.password.maxAgeDays;
    const expired =
      credential.mustChange ||
      (maxAge > 0 && credential.passwordChangedAt.getTime() + maxAge * DAY_MS <= now.getTime());
    // Contraseña vencida o marcada para cambio: no entra (se resuelve con el reset), sin sumar fallos.
    if (expired) return { ok: false };
    await this.prisma.user.update({
      where: { id: user.id },
      data: { failedLoginCount: 0, lockedUntil: null, lastLoginAt: now },
    });
    if (needsRehash(credential.passwordHash)) {
      await this.prisma.userCredential.update({
        where: { userId: credential.userId },
        // El rehash NO renueva `passwordChangedAt`: no extiende la edad de la contraseña.
        data: { passwordHash: await hashPassword(c.password) },
      });
    }
    return { ok: true, user, amr: ["pwd"] };
  }

  /** Backoff exponencial: tras `maxFailedAttempts` fallos, base x 2^(exceso), con tope. */
  private async registerFailure(user: User, failures: number, now: Date): Promise<void> {
    // Base de datos del tenant sobre entorno (con caché corta).
    const { maxFailedAttempts, lockoutSeconds, lockoutMaxSeconds } =
      await this.policy.effectiveForTenant(user.tenantId);
    const excess = failures - maxFailedAttempts;
    const lockedUntil =
      excess >= 0
        ? new Date(now.getTime() + Math.min(lockoutSeconds * 2 ** excess, lockoutMaxSeconds) * 1000)
        : null;
    await this.prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: user.id },
        data: {
          failedLoginCount: { increment: 1 },
          ...(lockedUntil === null ? {} : { lockedUntil }),
        },
      });
      // Solo se llega acá con la cuenta NO bloqueada: toda marca de bloqueo es una transición nueva.
      if (lockedUntil !== null) {
        await this.events.emit(tx, {
          tenantId: user.tenantId,
          type: "user.locked",
          subject: user.publicId,
          data: { id: user.publicId, lockedUntil: lockedUntil.toISOString() },
        });
      }
    });
  }
}
