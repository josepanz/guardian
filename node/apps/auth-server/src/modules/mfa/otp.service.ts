// OTP por email y SMS (spec/OTP.md §3). Patrón: servicio de dominio sobre el core — el código es
// CSPRNG sin sesgo (`generateOtpCode`), se guarda `HMAC(SK("otp"), challengeId ‖ code)` y la
// verificación (orden consumido > intentos > vencido > hash en tiempo constante) es `checkOtp` del
// core. Acá viven: TTL 5 min, 5 intentos, cooldown entre reenvíos, un reenvío invalida el desafío
// anterior y el consumo atómico (`updateMany where consumedAt is null`). El destinatario es el
// email del usuario (factor `email`) o el teléfono cifrado del factor (`sms`).
import { Inject, Injectable, ServiceUnavailableException } from "@nestjs/common";
import type { MfaFactor, User } from "@prisma/client";
import {
  GuardianError,
  OTP_MAX_ATTEMPTS,
  OTP_TTL_SECONDS,
  checkOtp,
  checkResendAllowed,
  generateOtpCode,
  otpHash,
  randomUuid,
  wipe,
} from "@josepanz/guardian-core";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { NotificationPort } from "../notifications/notification.port";
import { SecretBoxService } from "./secret-box.service";

const OTP_DIGITS = 6;

@Injectable()
export class OtpService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly keys: KeyRingService,
    private readonly box: SecretBoxService,
    private readonly notifications: NotificationPort,
  ) {}

  /** Destinatario real del factor (nunca se devuelve a la UI: solo el enmascarado). */
  recipient(factor: MfaFactor, user: User): string | undefined {
    if (factor.type === "email") return user.email;
    const phone = this.box.open(factor.id, factor.secretCiphertext);
    if (phone === undefined) return undefined;
    try {
      return phone.toString("utf8");
    } finally {
      wipe(phone);
    }
  }

  /**
   * Emite un desafío y lo envía. Cooldown activo: 429 con `Retry-After`. Sin proveedor que lo
   * entregue: 503 (el desafío se invalida para que no quede un código que nadie recibió).
   */
  async send(user: User, tenantSlug: string, factor: MfaFactor, purpose: string): Promise<void> {
    const now = this.clock.nowDate();
    const previous = await this.prisma.otpChallenge.findFirst({
      where: { userId: user.id, factorId: factor.id },
      orderBy: { lastSentAt: "desc" },
    });
    if (previous !== null) {
      try {
        checkResendAllowed(
          Math.floor(previous.lastSentAt.getTime() / 1000),
          this.clock.nowSeconds(),
          this.config.mfa.otpCooldownSeconds,
        );
      } catch (e) {
        if (!(e instanceof GuardianError)) throw e;
        const elapsed = this.clock.nowSeconds() - Math.floor(previous.lastSentAt.getTime() / 1000);
        throw new RateLimitedException(Math.max(1, this.config.mfa.otpCooldownSeconds - elapsed));
      }
    }
    const to = this.recipient(factor, user);
    if (to === undefined) throw new ServiceUnavailableException();
    const id = randomUuid();
    const code = generateOtpCode(OTP_DIGITS);
    const version = this.keys.ring.activeVersion();
    await this.prisma.$transaction(async (tx) => {
      // Un reenvío invalida el desafío anterior.
      await tx.otpChallenge.updateMany({
        where: { userId: user.id, factorId: factor.id, consumedAt: null },
        data: { consumedAt: now },
      });
      await tx.otpChallenge.create({
        data: {
          id,
          tenantId: user.tenantId,
          userId: user.id,
          factorId: factor.id,
          channel: factor.type === "sms" ? "sms" : "email",
          purpose,
          codeHash: otpHash(this.keys.ring, version, id, code),
          masterKeyVersion: version,
          maxAttempts: OTP_MAX_ATTEMPTS,
          destinationMasked: factor.destinationMasked ?? "",
          lastSentAt: now,
          expiresAt: new Date(now.getTime() + OTP_TTL_SECONDS * 1000),
        },
      });
    });
    const delivered = await this.notifications.deliver({
      channel: factor.type === "sms" ? "sms" : "email",
      to,
      template: "otp",
      tenantSlug,
      vars: { code, minutes: String(OTP_TTL_SECONDS / 60) },
    });
    if (!delivered) {
      await this.prisma.otpChallenge.updateMany({
        where: { id, consumedAt: null },
        data: { consumedAt: now },
      });
      throw new ServiceUnavailableException();
    }
  }

  /** Verifica el código del desafío vigente del factor; un acierto lo consume (un solo uso). */
  async verify(userId: string, factorId: string, code: string): Promise<boolean> {
    const challenge = await this.prisma.otpChallenge.findFirst({
      where: { userId, factorId, consumedAt: null },
      orderBy: { lastSentAt: "desc" },
    });
    if (challenge === null) return false;
    try {
      checkOtp({
        ring: this.keys.ring,
        version: challenge.masterKeyVersion,
        challengeId: challenge.id,
        code,
        now: this.clock.nowSeconds(),
        state: {
          hash: challenge.codeHash,
          expiresAt: Math.floor(challenge.expiresAt.getTime() / 1000),
          attempts: challenge.attempts,
          maxAttempts: challenge.maxAttempts,
          consumed: challenge.consumedAt !== null,
        },
      });
    } catch (e) {
      if (!(e instanceof GuardianError)) throw e;
      if (e.code === "INVALID_CODE") {
        await this.prisma.otpChallenge.updateMany({
          where: { id: challenge.id, attempts: { lt: challenge.maxAttempts } },
          data: { attempts: { increment: 1 } },
        });
      }
      return false;
    }
    const consumed = await this.prisma.otpChallenge.updateMany({
      where: { id: challenge.id, consumedAt: null },
      data: { consumedAt: this.clock.nowDate() },
    });
    return consumed.count === 1;
  }
}
