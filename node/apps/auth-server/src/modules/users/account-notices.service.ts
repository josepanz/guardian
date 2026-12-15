// Avisos de cuenta NO bloqueantes que se muestran después de autenticar (login-ui) y en "Mi cuenta":
// contraseña próxima a vencer y datos incompletos (sin nombre). Patrón: cálculo puro + un servicio
// fino que lee la credencial. Reglas:
//  - solo se calculan para un usuario YA autenticado (el llamador lo garantiza); nada de esto se
//    expone antes de autenticar ni en respuestas de login fallido;
//  - el vencimiento solo aplica a cuentas con contraseña local (las federadas y LDAP no tienen
//    `UserCredential`) y con `PASSWORD_MAX_AGE_DAYS` > 0;
//  - el aviso (`passwordExpiryWarning`) exige además `PASSWORD_EXPIRY_WARNING_DAYS` > 0 y que
//    queden esos días o menos; nunca bloquea nada (el bloqueo real sigue siendo el de login).
import { Inject, Injectable } from "@nestjs/common";
import type { User } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

const DAY_MS = 86_400_000;

export interface AccountNotices {
  /** Vencimiento de la contraseña local (ISO 8601); ausente si no vence o no tiene contraseña local. */
  readonly passwordExpiresAt?: string;
  /** Días enteros que quedan (>= 0, redondeo hacia arriba); acompaña a `passwordExpiresAt`. */
  readonly passwordDaysRemaining?: number;
  /** `true` si corresponde avisar del vencimiento (umbral configurado y alcanzado). */
  readonly passwordExpiryWarning: boolean;
  /** `true` si el usuario no tiene nombre para mostrar. */
  readonly missingName: boolean;
}

export interface NoticePolicy {
  readonly maxAgeDays: number;
  readonly warningDays: number;
}

export const isMissingName = (displayName: string | null): boolean =>
  displayName === null || displayName.trim() === "";

/** Cálculo puro: `changedAt` es la fecha del último cambio de la contraseña local (o `null`). */
export function computeNotices(
  user: Pick<User, "displayName">,
  changedAt: Date | null,
  policy: NoticePolicy,
  now: Date,
): AccountNotices {
  const missingName = isMissingName(user.displayName);
  if (changedAt === null || policy.maxAgeDays <= 0) {
    return { passwordExpiryWarning: false, missingName };
  }
  const expires = changedAt.getTime() + policy.maxAgeDays * DAY_MS;
  const remaining = Math.max(0, Math.ceil((expires - now.getTime()) / DAY_MS));
  return {
    passwordExpiresAt: new Date(expires).toISOString(),
    passwordDaysRemaining: remaining,
    passwordExpiryWarning: policy.warningDays > 0 && remaining <= policy.warningDays,
    missingName,
  };
}

/** ¿Hay algo que mostrar en el paso de aviso posterior al login? */
export const hasLoginNotice = (n: AccountNotices): boolean =>
  n.passwordExpiryWarning || n.missingName;

@Injectable()
export class AccountNoticesService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  async forUser(user: User): Promise<AccountNotices> {
    const credential = await this.prisma.userCredential.findFirst({ where: { userId: user.id } });
    return computeNotices(
      user,
      credential?.passwordChangedAt ?? null,
      {
        maxAgeDays: this.config.password.maxAgeDays,
        warningDays: this.config.password.expiryWarningDays,
      },
      this.clock.nowDate(),
    );
  }
}
