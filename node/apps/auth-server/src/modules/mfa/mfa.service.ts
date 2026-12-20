// Orquestador de MFA. Patrón: facade de dominio sobre los servicios de cada factor (TOTP, OTP,
// WebAuthn, recuperación) y la política por tenant y rol. Implementa `MfaGate` (¿hace falta un
// segundo factor?). Reglas:
//  - modo `off`: sin MFA; `optional`: se exige si el usuario ya tiene un factor usable; `required`
//    (o `acr_values` >= 2): sin factor usable, el login pasa por enrolamiento.
//  - solo cuentan los factores permitidos por la política; un factor deshabilitado por política no
//    sirve ni para verificar ni para enrolar.
//  - el enrolamiento solo se permite a quien NO tiene un factor usable (nadie agrega factores sin
//    demostrar uno previo); la primera activación genera los códigos de recuperación.
//  - cada verificación devuelve los tokens `amr` que aporta; el `acr` se deriva de ellos (acr.ts).
import { Inject, Injectable } from "@nestjs/common";
import type { MfaFactor, Tenant, User } from "@prisma/client";
import { randomUuid } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { MfaGate, type MfaRequirement } from "../identity/identity-source";
import { NotificationPort } from "../notifications/notification.port";
import { maskRecipient, normalizePhone } from "../notifications/recipient";
import { SecretBoxService } from "./secret-box.service";
import {
  type ClientMfaPolicy,
  parseTenantPolicy,
  resolvePolicy,
  type EffectivePolicy,
  type FactorKind,
} from "./mfa-policy";
import { parseAuthSettings } from "../tenants/auth-settings";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { OtpService } from "./otp.service";
import { RecoveryService } from "./recovery.service";
import { TotpService, type TotpEnrollment } from "./totp.service";
import { WebAuthnService, type CredentialView } from "./webauthn.service";

export type VerifyMethod = "totp" | "otp" | "recovery";

export interface FactorView {
  readonly id: string;
  readonly type: FactorKind;
  readonly label: string | null;
  /** Destino enmascarado (email o teléfono), nunca el completo. */
  readonly destination: string | null;
}

export interface MfaStateView {
  readonly mode: EffectivePolicy["mode"];
  readonly mustEnroll: boolean;
  readonly methods: readonly FactorView[];
  readonly recovery: boolean;
  /** Tipos de factor que el usuario puede enrolar (vacío si ya tiene uno usable). */
  readonly enrollable: readonly FactorKind[];
  readonly credentials: readonly CredentialView[];
}

/** Factor activo del usuario tal como lo ve "Mi cuenta" (nunca secretos ni clave pública). */
export interface SelfFactorView extends FactorView {
  readonly createdAt: Date;
  /** `false` si la política del tenant (o de sus roles) ya no admite este tipo de factor. */
  readonly usable: boolean;
}

export interface SelfMfaView {
  readonly mode: EffectivePolicy["mode"];
  readonly allowedFactors: readonly FactorKind[];
  readonly factors: readonly SelfFactorView[];
  readonly recoveryRemaining: number;
  /** El tenant permite entrar sin contraseña con una passkey. */
  readonly passkeyLogin: boolean;
}

const AMR_BY_TYPE: Readonly<Record<FactorKind, string>> = {
  totp: "otp",
  email: "otp",
  sms: "sms",
  webauthn: "hwk",
};

@Injectable()
export class MfaService extends MfaGate {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly box: SecretBoxService,
    private readonly totp: TotpService,
    private readonly otp: OtpService,
    private readonly recovery: RecoveryService,
    private readonly webauthn: WebAuthnService,
    private readonly notifications: NotificationPort,
    private readonly events: WebhookEventsService,
  ) {
    super();
  }

  async policyFor(user: User, tenant: Tenant, client?: ClientMfaPolicy): Promise<EffectivePolicy> {
    const memberships = await this.prisma.userRole.findMany({
      where: { userId: user.id, tenantId: tenant.id },
    });
    const now = this.clock.nowDate().getTime();
    const live = memberships.filter((m) => m.expiresAt === null || m.expiresAt.getTime() > now);
    const roles =
      live.length === 0
        ? []
        : await this.prisma.role.findMany({
            where: { tenantId: tenant.id, id: { in: live.map((m) => m.roleId) }, deletedAt: null },
          });
    const policy = resolvePolicy(
      parseTenantPolicy(tenant.settings),
      this.config.mfa.defaultMode,
      roles.map((r) => r.name),
      client,
    );
    // Canal SMS apagado a propósito: el factor `sms` no existe para nadie (mismo efecto que si la
    // política no lo admitiera: no se ofrece, no se enrola, no se envía ni se verifica).
    return this.notifications.isChannelEnabled("sms")
      ? policy
      : { ...policy, allowedFactors: policy.allowedFactors.filter((f) => f !== "sms") };
  }

  private async usableFactors(user: User, policy: EffectivePolicy): Promise<MfaFactor[]> {
    const rows = await this.prisma.mfaFactor.findMany({
      where: { userId: user.id, enabled: true },
      orderBy: { createdAt: "asc" },
    });
    return rows.filter((f) => (policy.allowedFactors as readonly string[]).includes(f.type));
  }

  async requirement(
    user: User,
    tenantId: string,
    minAcrLevel: number,
    client?: ClientMfaPolicy,
  ): Promise<MfaRequirement> {
    const tenant = await this.prisma.tenant.findFirst({ where: { id: tenantId } });
    if (tenant === null) return "enroll"; // fallo cerrado: sin tenant no hay login sin factor
    return this.requirementFor(user, tenant, minAcrLevel, client);
  }

  async requirementFor(
    user: User,
    tenant: Tenant,
    minAcrLevel: number,
    client?: ClientMfaPolicy,
  ): Promise<MfaRequirement> {
    const policy = await this.policyFor(user, tenant, client);
    if (policy.mode === "off") return "none";
    if ((await this.usableFactors(user, policy)).length > 0) return "challenge";
    return policy.mode === "required" || minAcrLevel >= 2 ? "enroll" : "none";
  }

  async describe(user: User, tenant: Tenant, client?: ClientMfaPolicy): Promise<MfaStateView> {
    const policy = await this.policyFor(user, tenant, client);
    const usable = await this.usableFactors(user, policy);
    return {
      mode: policy.mode,
      mustEnroll: usable.length === 0,
      methods: usable.map((f) => ({
        id: f.publicId,
        type: f.type,
        label: f.label,
        destination: f.destinationMasked,
      })),
      recovery: usable.length > 0 && (await this.recovery.remaining(user.id)) > 0,
      enrollable: usable.length === 0 ? policy.allowedFactors : [],
      credentials: await this.webauthn.list(user.id),
    };
  }

  /** Vista de autoservicio: todos los factores activos, usables o no según la política. */
  async describeSelf(user: User, tenant: Tenant): Promise<SelfMfaView> {
    const policy = await this.policyFor(user, tenant);
    const rows = await this.prisma.mfaFactor.findMany({
      where: { userId: user.id, enabled: true },
      orderBy: { createdAt: "asc" },
    });
    return {
      mode: policy.mode,
      allowedFactors: policy.allowedFactors,
      factors: rows.map((f) => ({
        id: f.publicId,
        type: f.type,
        label: f.label,
        destination: f.destinationMasked,
        createdAt: f.createdAt,
        usable: (policy.allowedFactors as readonly string[]).includes(f.type),
      })),
      recoveryRemaining: await this.recovery.remaining(user.id),
      passkeyLogin:
        parseAuthSettings(tenant.settings).passkeyLogin &&
        policy.allowedFactors.includes("webauthn"),
    };
  }

  /** ¿Puede entrar sin contraseña con passkey? (flag del tenant + `webauthn` permitido al usuario). */
  async passkeyLoginAllowed(user: User, tenant: Tenant): Promise<boolean> {
    if (!parseAuthSettings(tenant.settings).passkeyLogin) return false;
    return (await this.policyFor(user, tenant)).allowedFactors.includes("webauthn");
  }

  // ------------------------------------------------------------------ verificación

  private async factorById(user: User, publicId: string, policy: EffectivePolicy) {
    const factor = await this.prisma.mfaFactor.findFirst({
      where: { userId: user.id, tenantId: user.tenantId, publicId, enabled: true },
    });
    return factor !== null && (policy.allowedFactors as readonly string[]).includes(factor.type)
      ? factor
      : null;
  }

  /** Dispara el OTP de un factor email o SMS ya activo. */
  async sendLoginOtp(
    user: User,
    tenant: Tenant,
    factorPublicId: string,
    client?: ClientMfaPolicy,
  ): Promise<boolean> {
    const policy = await this.policyFor(user, tenant, client);
    const factor = await this.factorById(user, factorPublicId, policy);
    if (factor === null || (factor.type !== "email" && factor.type !== "sms")) return false;
    await this.otp.send(user, tenant.slug, factor, "login");
    return true;
  }

  /** Tokens `amr` que aporta una verificación correcta; `undefined` si no verifica. */
  async verify(
    user: User,
    tenant: Tenant,
    method: VerifyMethod,
    code: string,
    factorPublicId: string | undefined,
    client?: ClientMfaPolicy,
  ): Promise<readonly string[] | undefined> {
    const policy = await this.policyFor(user, tenant, client);
    if (method === "recovery") {
      if ((await this.usableFactors(user, policy)).length === 0) return undefined;
      return (await this.recovery.consume(user.id, code))
        ? ["rec", ...(policy.recoveryCountsAsMfa ? ["mfa"] : [])]
        : undefined;
    }
    if (method === "totp") {
      const candidates = (await this.usableFactors(user, policy)).filter(
        (f) => f.type === "totp" && (factorPublicId === undefined || f.publicId === factorPublicId),
      );
      for (const factor of candidates) {
        if ((await this.totp.check(factor, code)).ok) return [AMR_BY_TYPE.totp, "mfa"];
      }
      return undefined;
    }
    if (factorPublicId === undefined) return undefined;
    const factor = await this.factorById(user, factorPublicId, policy);
    if (factor === null || (factor.type !== "email" && factor.type !== "sms")) return undefined;
    return (await this.otp.verify(user.id, factor.id, code))
      ? [AMR_BY_TYPE[factor.type], "mfa"]
      : undefined;
  }

  /** `amr` de una autenticación WebAuthn correcta (la ceremonia la verifica `WebAuthnService`). */
  webauthnAmr(): readonly string[] {
    return [AMR_BY_TYPE.webauthn, "mfa"];
  }

  // ------------------------------------------------------------------ enrolamiento

  /** Solo quien no tiene un factor usable puede enrolar, y solo tipos permitidos por la política. */
  async canEnroll(
    user: User,
    tenant: Tenant,
    type: FactorKind,
    client?: ClientMfaPolicy,
  ): Promise<boolean> {
    const policy = await this.policyFor(user, tenant, client);
    if (!policy.allowedFactors.includes(type) || policy.mode === "off") return false;
    return (await this.usableFactors(user, policy)).length === 0;
  }

  /**
   * Autoservicio: agregar un factor (también con otros ya activos) es posible si la política admite
   * el tipo y MFA no está apagado. La prueba de reautenticación la exige quien llama (step-up).
   */
  async canEnrollSelf(user: User, tenant: Tenant, type: FactorKind): Promise<boolean> {
    const policy = await this.policyFor(user, tenant);
    return policy.mode !== "off" && policy.allowedFactors.includes(type);
  }

  /** Confirma un factor email/SMS pendiente sin exigir que el usuario no tenga otros (autoservicio). */
  async confirmOtpSelf(
    user: User,
    tenant: Tenant,
    factorPublicId: string,
    code: string,
  ): Promise<MfaFactor | null> {
    const factor =
      (await this.pendingFactor(user, factorPublicId, "email")) ??
      (await this.pendingFactor(user, factorPublicId, "sms"));
    if (factor === null || !(await this.canEnrollSelf(user, tenant, factor.type))) return null;
    if (!(await this.otp.verify(user.id, factor.id, code))) return null;
    const activated = await this.prisma.mfaFactor.updateMany({
      where: { id: factor.id, enabled: false },
      data: { enabled: true, verifiedAt: this.clock.nowDate() },
    });
    return activated.count === 1 ? factor : null;
  }

  /** Confirma un TOTP pendiente (autoservicio): la política ya se comprobó al iniciar. */
  confirmTotpSelf(user: User, factorPublicId: string, code: string): Promise<MfaFactor | null> {
    return this.confirmTotp(user, factorPublicId, code);
  }

  enrollTotp(user: User): Promise<TotpEnrollment> {
    return this.totp.enroll(user, undefined);
  }

  private async pendingFactor(user: User, publicId: string, type: FactorKind) {
    return this.prisma.mfaFactor.findFirst({
      where: { userId: user.id, tenantId: user.tenantId, publicId, type, enabled: false },
    });
  }

  async confirmTotp(user: User, factorPublicId: string, code: string): Promise<MfaFactor | null> {
    const factor = await this.pendingFactor(user, factorPublicId, "totp");
    return factor !== null && (await this.totp.confirm(factor, code)) ? factor : null;
  }

  /** Crea un factor email/SMS sin activar y envía el código de confirmación. */
  async enrollOtp(
    user: User,
    tenant: Tenant,
    type: "email" | "sms",
    phone: string | undefined,
  ): Promise<MfaFactor | null> {
    await this.prisma.mfaFactor.deleteMany({ where: { userId: user.id, type, enabled: false } });
    let destination = user.email;
    let sealed: string | null = null;
    const id = randomUuid();
    if (type === "sms") {
      const normalized =
        phone === undefined
          ? undefined
          : normalizePhone(phone, this.config.notifications.defaultPhonePrefix);
      if (normalized === undefined) return null;
      destination = normalized;
      sealed = this.box.seal(id, Buffer.from(normalized, "utf8"));
    }
    const factor = await this.prisma.mfaFactor.create({
      data: {
        id,
        tenantId: user.tenantId,
        userId: user.id,
        type,
        secretCiphertext: sealed,
        destinationMasked: maskRecipient(destination),
      },
    });
    await this.otp.send(user, tenant.slug, factor, "enroll");
    return factor;
  }

  async confirmOtp(
    user: User,
    tenant: Tenant,
    factorPublicId: string,
    code: string,
    client?: ClientMfaPolicy,
  ): Promise<MfaFactor | null> {
    const factor =
      (await this.pendingFactor(user, factorPublicId, "email")) ??
      (await this.pendingFactor(user, factorPublicId, "sms"));
    if (factor === null || !(await this.canEnroll(user, tenant, factor.type, client))) return null;
    if (!(await this.otp.verify(user.id, factor.id, code))) return null;
    const activated = await this.prisma.mfaFactor.updateMany({
      where: { id: factor.id, enabled: false },
      data: { enabled: true, verifiedAt: this.clock.nowDate() },
    });
    return activated.count === 1 ? factor : null;
  }

  /**
   * Cierra un enrolamiento: aviso de cambio de factor y, si el usuario no tenía códigos de
   * recuperación, genera los 10 (se devuelven una sola vez).
   */
  async finishEnrollment(
    user: User,
    tenant: Tenant,
    type: FactorKind,
  ): Promise<string[] | undefined> {
    // El factor ya se activó en un paso anterior (sin transacción): evento best effort.
    await this.events.emitSafe({
      tenantId: user.tenantId,
      type: "user.mfa_enrolled",
      subject: user.publicId,
      data: { id: user.publicId, factor: type },
    });
    await this.notifications.send({
      channel: "email",
      to: user.email,
      template: "factor-changed",
      tenantSlug: tenant.slug,
      vars: { factor: type },
    });
    if ((await this.recovery.remaining(user.id)) > 0) return undefined;
    return this.recovery.regenerate(user.tenantId, user.id);
  }

  async loginAlert(user: User, tenant: Tenant, clientName: string): Promise<void> {
    const policy = await this.policyFor(user, tenant);
    if (!policy.loginAlerts) return;
    await this.notifications.send({
      channel: "email",
      to: user.email,
      template: "login-alert",
      tenantSlug: tenant.slug,
      vars: { client: clientName },
    });
  }
}
