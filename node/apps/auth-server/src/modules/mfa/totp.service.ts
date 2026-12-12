// TOTP (RFC 6238, spec/OTP.md §2). Patrón: servicio de dominio sobre el core — el cálculo y la
// ventana ±1 son del core (`validateTotp`); acá viven el enrolamiento (secreto cifrado con GEE-1,
// URI `otpauth://` para el QR, activación con el primer código) y la regla anti-replay: el paso
// aceptado se persiste con un `updateMany` condicional atómico (`lastUsedStep` < paso), así que el
// mismo paso no se acepta dos veces ni entre procesos concurrentes.
import { Inject, Injectable } from "@nestjs/common";
import type { MfaFactor, User } from "@prisma/client";
import {
  b64uDecode,
  GuardianError,
  randomToken,
  randomUuid,
  validateTotp,
  wipe,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { base32Encode } from "./base32";
import { SecretBoxService } from "./secret-box.service";

const TOTP_OPTIONS = { digits: 6, algorithm: "SHA1", period: 30 } as const;
const SECRET_BYTES = 20;

export interface TotpEnrollment {
  readonly factor: MfaFactor;
  /** Se muestra UNA vez (QR y entrada manual). */
  readonly otpauthUri: string;
  readonly secretBase32: string;
}

export type TotpResult = { readonly ok: true; readonly step: number } | { readonly ok: false };

@Injectable()
export class TotpService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly box: SecretBoxService,
  ) {}

  /** Crea un factor TOTP sin activar (descarta otros TOTP sin confirmar del mismo usuario). */
  async enroll(user: User, label: string | undefined): Promise<TotpEnrollment> {
    await this.prisma.mfaFactor.deleteMany({
      where: { userId: user.id, type: "totp", enabled: false },
    });
    const secret = b64uDecode(randomToken(SECRET_BYTES));
    const id = randomUuid();
    try {
      const factor = await this.prisma.mfaFactor.create({
        data: {
          id,
          tenantId: user.tenantId,
          userId: user.id,
          type: "totp",
          label: label ?? null,
          secretCiphertext: this.box.seal(id, secret),
          algorithm: TOTP_OPTIONS.algorithm,
          digits: TOTP_OPTIONS.digits,
          periodSeconds: TOTP_OPTIONS.period,
        },
      });
      const secretBase32 = base32Encode(secret);
      return { factor, secretBase32, otpauthUri: this.uri(user.email, secretBase32) };
    } finally {
      wipe(secret);
    }
  }

  private uri(account: string, secretBase32: string): string {
    const issuer = this.config.mfa.issuerName;
    const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
    const q = new URLSearchParams({
      secret: secretBase32,
      issuer,
      algorithm: TOTP_OPTIONS.algorithm,
      digits: String(TOTP_OPTIONS.digits),
      period: String(TOTP_OPTIONS.period),
    });
    return `otpauth://totp/${label}?${q.toString()}`;
  }

  /** Valida `code` contra el factor y consume el paso de forma atómica. */
  async check(factor: MfaFactor, code: string): Promise<TotpResult> {
    const secret = this.box.open(factor.id, factor.secretCiphertext);
    if (secret === undefined) return { ok: false };
    try {
      const last = factor.lastUsedStep === null ? undefined : Number(factor.lastUsedStep);
      const { step } = validateTotp(secret, {
        ...TOTP_OPTIONS,
        code,
        now: this.clock.nowSeconds(),
        lastUsedStep: last,
      });
      const claimed = await this.prisma.mfaFactor.updateMany({
        where: {
          id: factor.id,
          OR: [{ lastUsedStep: null }, { lastUsedStep: { lt: BigInt(step) } }],
        },
        data: { lastUsedStep: BigInt(step) },
      });
      return claimed.count === 1 ? { ok: true, step } : { ok: false };
    } catch (e) {
      if (e instanceof GuardianError) return { ok: false }; // formato, código inválido o paso repetido
      throw e;
    } finally {
      wipe(secret);
    }
  }

  /** Confirma el enrolamiento con el primer código: activa el factor (una sola vez). */
  async confirm(factor: MfaFactor, code: string): Promise<boolean> {
    if (factor.enabled) return false;
    const result = await this.check(factor, code);
    if (!result.ok) return false;
    const activated = await this.prisma.mfaFactor.updateMany({
      where: { id: factor.id, enabled: false },
      data: { enabled: true, verifiedAt: this.clock.nowDate() },
    });
    return activated.count === 1;
  }
}
