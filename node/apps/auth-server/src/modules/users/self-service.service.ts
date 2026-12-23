// Autoservicio de cuenta ("Mi cuenta" de login-ui). Patrón: servicio de aplicación acotado al
// usuario del token — NINGÚN método recibe el id de otro usuario: todo se resuelve desde el
// `SelfPrincipal`, y los ids de factor y sesión de la ruta se buscan siempre con `userId` propio
// ("no existe" y "no es tuyo" son el mismo 404, anti-BOLA). Reglas:
//  - operaciones sensibles (enrolar, borrar factores, regenerar códigos, cambiar la contraseña)
//    exigen autenticación reciente (`max_age`) y, si el usuario ya tiene un factor usable, `acr`
//    de MFA (RFC 9470: 401 `insufficient_user_authentication` con los valores que hay que pedir);
//  - el primer factor se puede agregar con la sola autenticación reciente (resuelve el MFA
//    `optional` sin factores); los siguientes exigen MFA;
//  - no se puede borrar el último factor usable si la política exige MFA (`required`);
//  - los códigos de recuperación se devuelven UNA vez (al activar el primer factor o al regenerar);
//  - cambiar la contraseña revoca el resto de las sesiones (la actual sigue viva).
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from "@nestjs/common";
import type { Tenant, User } from "@prisma/client";
import { PasswordVerifier, hashPassword } from "@josepanz/guardian-core";
import type { SelfPrincipal } from "../../common/auth/self-principal";
import { evaluateStepUp, stepUpError, type StepUpNeed } from "../../common/auth/step-up";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson, type SelfFieldView } from "../attributes/attributes.service";
import { ACR_MFA } from "../mfa/acr";
import type { FactorKind } from "../mfa/mfa-policy";
import { LegalService, type MyLegalView } from "../legal/legal.service";
import { MfaService, type SelfMfaView } from "../mfa/mfa.service";
import { RecoveryService } from "../mfa/recovery.service";
import { WebAuthnService } from "../mfa/webauthn.service";
import { WebauthnChallengeService } from "../mfa/webauthn-challenge.service";
import { NotificationPort } from "../notifications/notification.port";
import { SessionService } from "../session/session.service";
import { TenantService } from "../tenants/tenant.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { AccountNoticesService } from "./account-notices.service";
import { PasswordPolicyService } from "./password-policy.service";
import { normalizeDisplayName } from "./display-name";

/** Antigüedad máxima de la autenticación para agregar o quitar factores. */
export const FACTOR_REAUTH_SECONDS = 600;
/** Antigüedad máxima de la autenticación para cambiar la contraseña. */
export const PASSWORD_REAUTH_SECONDS = 300;

export interface MeView {
  /** `sub` público del usuario (lo lee `GuardianProvider` de `@josepanz/guardian-react`). */
  readonly subject: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly emailVerified: boolean;
  /** `true` si la cuenta tiene contraseña local (las federadas no la tienen). */
  readonly hasPassword: boolean;
  readonly tenant: { readonly id: string; readonly slug: string; readonly name: string };
  readonly permissions: readonly string[];
  readonly session: {
    readonly id: string;
    readonly acr: string | undefined;
    readonly authTime: number | undefined;
  };
  readonly mfa: SelfMfaView;
  /**
   * Vencimiento de la contraseña local: ausente si no vence (`PASSWORD_MAX_AGE_DAYS` = 0) o la
   * cuenta no tiene contraseña local.
   */
  readonly passwordExpiresAt?: string;
  readonly passwordDaysRemaining?: number;
  /** `true` si corresponde mostrar el aviso (umbral `PASSWORD_EXPIRY_WARNING_DAYS` alcanzado). */
  readonly passwordExpiryWarning: boolean;
  /** `true` si el usuario no tiene nombre para mostrar. */
  readonly missingName: boolean;
  /** Atributos extensibles que la persona puede editar (`editableBy: self`) y sus valores (oleada 22). */
  readonly attributes: {
    readonly fields: readonly SelfFieldView[];
    readonly values: AttributeMap;
  };
}

export interface SessionView {
  readonly id: string;
  readonly client: string | null;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly authTime: string;
  readonly expiresAt: string;
  readonly acr: string | null;
  readonly amr: readonly string[];
  /** Es la sesión con la que se hizo esta request. */
  readonly current: boolean;
}

export interface EnrolledResult {
  /** Solo si no había códigos de recuperación: se muestran una vez. */
  readonly recoveryCodes?: readonly string[];
}

interface Actor {
  readonly user: User;
  readonly tenant: Tenant;
}

@Injectable()
export class SelfServiceService {
  private readonly verifier = new PasswordVerifier();

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly tenants: TenantService,
    private readonly mfa: MfaService,
    private readonly recovery: RecoveryService,
    private readonly webauthn: WebAuthnService,
    private readonly challenges: WebauthnChallengeService,
    private readonly sessions: SessionService,
    private readonly passwordPolicy: PasswordPolicyService,
    private readonly notifications: NotificationPort,
    private readonly audit: AuditService,
    private readonly notices: AccountNoticesService,
    private readonly events: WebhookEventsService,
    private readonly legalDocs: LegalService,
    private readonly attributeDefs: AttributesService,
  ) {}

  private async actor(p: SelfPrincipal): Promise<Actor> {
    const user = await this.prisma.user.findFirst({
      where: { id: p.userId, tenantId: p.tenantId, status: "active", deletedAt: null },
    });
    const tenant = await this.tenants.findActiveById(p.tenantId);
    if (user === null || tenant === null) throw new UnauthorizedException();
    return { user, tenant };
  }

  private record(
    p: SelfPrincipal,
    action: string,
    outcome: "success" | "failure" | "denied",
    resource = "",
    reason = "",
  ): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${p.tenantPublicId}`,
      tenantId: p.tenantId,
      actor: `user:${p.userPublicId}`,
      action,
      resource,
      outcome,
      ...(reason === "" ? {} : { reason }),
    });
  }

  /** Reautenticación reciente y, con un factor usable, `acr` de MFA; si no, 401 RFC 9470. */
  private async requireReauth(
    p: SelfPrincipal,
    { user, tenant }: Actor,
    maxAge: number,
  ): Promise<void> {
    const state = await this.mfa.describeSelf(user, tenant);
    const need: StepUpNeed = {
      maxAge,
      ...(state.factors.some((f) => f.usable) ? { acr: ACR_MFA } : {}),
    };
    const verdict = evaluateStepUp(p, need, this.clock.nowSeconds());
    if (verdict.ok) return;
    await this.record(
      p,
      "me.step-up",
      "denied",
      "",
      verdict.acrOk ? "STEP_UP_STALE" : "STEP_UP_ACR",
    );
    throw stepUpError(need, verdict.acrOk);
  }

  // ------------------------------------------------------------------ perfil

  /** Aceptaciones de la propia persona (solo lectura; la aceptación se hace en el login). */
  legal(p: SelfPrincipal): Promise<MyLegalView> {
    return this.legalDocs.myView(p.tenantId, p.userId);
  }

  async profile(p: SelfPrincipal, permissions: readonly string[]): Promise<MeView> {
    const { user, tenant } = await this.actor(p);
    const credential = await this.prisma.userCredential.findFirst({ where: { userId: user.id } });
    return {
      subject: user.publicId,
      email: user.email,
      displayName: user.displayName,
      emailVerified: user.emailVerified,
      hasPassword: credential !== null,
      tenant: { id: tenant.publicId, slug: tenant.slug, name: tenant.name },
      permissions,
      session: { id: p.sessionId, acr: p.acr, authTime: p.authTime },
      mfa: await this.mfa.describeSelf(user, tenant),
      ...(await this.notices.forUser(user)),
      attributes: (await this.attributeDefs.forEntity(tenant.id, "user")).selfView(user.attributes),
    };
  }

  /**
   * Edita los atributos extensibles `editableBy: self` de la propia persona (oleada 22). Los demás
   * campos son de solo lectura para ella (422 `<clave>.readonly`); una clave no declarada es 422.
   * Auditado, con `user.updated` para quien sincroniza. Responde con los campos y valores vigentes.
   */
  async updateAttributes(
    p: SelfPrincipal,
    patch: Record<string, unknown>,
  ): Promise<{ fields: readonly SelfFieldView[]; values: AttributeMap }> {
    const a = await this.actor(p);
    const attrs = await this.attributeDefs.forEntity(a.tenant.id, "user");
    let next: AttributeMap;
    try {
      next = attrs.apply(a.user.attributes, patch, "self", "update");
    } catch (e) {
      await this.record(p, "me.attributes.update", "failure", "", "ATTRIBUTES_INVALID");
      throw e;
    }
    const changed = JSON.stringify(next) !== JSON.stringify(attrs.view(a.user.attributes));
    if (changed) {
      await this.prisma.$transaction(async (tx) => {
        const row = await tx.user.update({
          where: { id: a.user.id },
          data: { attributes: toJson(next) },
        });
        await this.events.emit(tx, {
          tenantId: a.tenant.id,
          type: "user.updated",
          subject: row.publicId,
          data: { id: row.publicId, changes: ["attributes"], status: row.status, attributes: next },
        });
      });
    }
    await this.record(p, "me.attributes.update", "success", `user:${p.userPublicId}`);
    return attrs.selfView(next);
  }

  /**
   * Edita el nombre para mostrar del propio usuario (el email NO se edita desde acá). El valor se
   * normaliza y valida (largo y caracteres); queda auditado y en la auditoría de datos (trigger).
   * Para cuentas aprovisionadas por JIT, el IdP solo aporta el nombre al crear la cuenta: no se
   * resincroniza en los logins siguientes, así que esta edición se conserva.
   */
  async updateProfile(p: SelfPrincipal, displayName: string): Promise<{ displayName: string }> {
    const a = await this.actor(p);
    const name = normalizeDisplayName(displayName);
    if (name === undefined) {
      await this.record(p, "me.profile.update", "failure", "", "DISPLAY_NAME_INVALID");
      throw new BadRequestException();
    }
    await this.prisma.user.update({ where: { id: a.user.id }, data: { displayName: name } });
    await this.record(p, "me.profile.update", "success", `user:${p.userPublicId}`);
    return { displayName: name };
  }

  // ------------------------------------------------------------------ factores

  private async allowEnroll(a: Actor, type: FactorKind): Promise<void> {
    if (!(await this.mfa.canEnrollSelf(a.user, a.tenant, type))) throw new ForbiddenException();
  }

  /** Aviso de cambio y, si no había códigos de recuperación, los genera (se devuelven una vez). */
  private async finishEnroll(
    p: SelfPrincipal,
    a: Actor,
    type: FactorKind,
    factorId: string,
  ): Promise<EnrolledResult> {
    const recoveryCodes = await this.mfa.finishEnrollment(a.user, a.tenant, type);
    await this.record(p, `me.factor.enroll.${type}`, "success", `factor:${factorId}`);
    return recoveryCodes === undefined ? {} : { recoveryCodes };
  }

  async beginTotp(p: SelfPrincipal) {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    await this.allowEnroll(a, "totp");
    const e = await this.mfa.enrollTotp(a.user);
    return { factorId: e.factor.publicId, otpauthUri: e.otpauthUri, secret: e.secretBase32 };
  }

  async confirmTotp(p: SelfPrincipal, factorId: string, code: string): Promise<EnrolledResult> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    await this.allowEnroll(a, "totp");
    const factor = await this.mfa.confirmTotpSelf(a.user, factorId, code);
    if (factor === null) {
      await this.record(p, "me.factor.enroll.totp", "failure", "", "MFA_ENROLL_INVALID");
      throw new BadRequestException();
    }
    return this.finishEnroll(p, a, "totp", factor.publicId);
  }

  async beginOtp(p: SelfPrincipal, type: "email" | "sms", phone: string | undefined) {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    await this.allowEnroll(a, type);
    const factor = await this.mfa.enrollOtp(a.user, a.tenant, type, phone);
    if (factor === null) throw new BadRequestException();
    return { factorId: factor.publicId, destination: factor.destinationMasked };
  }

  async confirmOtp(p: SelfPrincipal, factorId: string, code: string): Promise<EnrolledResult> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    const factor = await this.mfa.confirmOtpSelf(a.user, a.tenant, factorId, code);
    if (factor === null) {
      await this.record(p, "me.factor.enroll.otp", "failure", "", "MFA_ENROLL_INVALID");
      throw new BadRequestException();
    }
    return this.finishEnroll(p, a, factor.type, factor.publicId);
  }

  async webauthnOptions(p: SelfPrincipal): Promise<unknown> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    await this.allowEnroll(a, "webauthn");
    const options = await this.webauthn.registrationOptions(a.user);
    await this.challenges.issue(a.user.id, "register", options.challenge);
    return options;
  }

  async webauthnVerify(
    p: SelfPrincipal,
    response: unknown,
    label: string | undefined,
  ): Promise<EnrolledResult> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    await this.allowEnroll(a, "webauthn");
    const challenge = await this.challenges.take(a.user.id, "register");
    const factor =
      challenge === undefined
        ? undefined
        : await this.webauthn.register(a.user, response, challenge, label ?? "Passkey");
    if (factor === undefined) {
      await this.record(p, "me.factor.enroll.webauthn", "failure", "", "MFA_ENROLL_INVALID");
      throw new BadRequestException();
    }
    return this.finishEnroll(p, a, "webauthn", factor.publicId);
  }

  async removeFactor(p: SelfPrincipal, factorPublicId: string): Promise<void> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    const factor = await this.prisma.mfaFactor.findFirst({
      where: { userId: a.user.id, tenantId: a.tenant.id, publicId: factorPublicId },
    });
    if (factor === null) throw new NotFoundException();
    const state = await this.mfa.describeSelf(a.user, a.tenant);
    const usableOthers = state.factors.filter((f) => f.usable && f.id !== factor.publicId);
    const wasUsable = state.factors.some((f) => f.usable && f.id === factor.publicId);
    if (wasUsable && usableOthers.length === 0 && state.mode === "required") {
      await this.record(
        p,
        "me.factor.remove",
        "denied",
        `factor:${factor.publicId}`,
        "LAST_FACTOR",
      );
      throw new ConflictException();
    }
    await this.prisma.mfaFactor.deleteMany({ where: { id: factor.id, userId: a.user.id } });
    // Sin transacción en este punto: el evento se escribe justo después, best effort.
    await this.events.emitSafe({
      tenantId: a.tenant.id,
      type: "user.mfa_removed",
      subject: a.user.publicId,
      data: { id: a.user.publicId, factor: factor.type },
    });
    if (usableOthers.length === 0) {
      // Sin factores no hay nada que recuperar: los códigos restantes ya no sirven.
      await this.prisma.recoveryCode.deleteMany({ where: { userId: a.user.id } });
    }
    await this.notifications.send({
      channel: "email",
      to: a.user.email,
      template: "factor-changed",
      tenantSlug: a.tenant.slug,
      vars: { factor: factor.type },
    });
    await this.record(p, "me.factor.remove", "success", `factor:${factor.publicId}`);
  }

  async regenerateRecovery(p: SelfPrincipal): Promise<{ recoveryCodes: readonly string[] }> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, FACTOR_REAUTH_SECONDS);
    const state = await this.mfa.describeSelf(a.user, a.tenant);
    if (!state.factors.some((f) => f.usable)) throw new ConflictException();
    const recoveryCodes = await this.recovery.regenerate(a.user.tenantId, a.user.id);
    await this.notifications.send({
      channel: "email",
      to: a.user.email,
      template: "factor-changed",
      tenantSlug: a.tenant.slug,
      vars: { factor: "recovery" },
    });
    await this.record(p, "me.recovery.regenerate", "success");
    return { recoveryCodes };
  }

  // ------------------------------------------------------------------ sesiones

  async listSessions(p: SelfPrincipal): Promise<readonly SessionView[]> {
    const now = this.clock.nowDate().getTime();
    const rows = (
      await this.prisma.session.findMany({
        where: { userId: p.userId, tenantId: p.tenantId, revokedAt: null },
        orderBy: { createdAt: "desc" },
      })
    ).filter((s) => s.expiresAt.getTime() > now);
    const clientIds = [...new Set(rows.flatMap((s) => (s.clientId === null ? [] : [s.clientId])))];
    const clients =
      clientIds.length === 0
        ? []
        : await this.prisma.client.findMany({ where: { id: { in: clientIds } } });
    const names = new Map(clients.map((c) => [c.id, c.name]));
    return rows.map((s) => ({
      id: s.publicId,
      client: s.clientId === null ? null : (names.get(s.clientId) ?? null),
      createdAt: s.createdAt.toISOString(),
      lastSeenAt: s.lastSeenAt.toISOString(),
      authTime: s.authTime.toISOString(),
      expiresAt: s.expiresAt.toISOString(),
      acr: s.acr,
      amr: s.amr,
      current: s.publicId === p.sessionId,
    }));
  }

  /** Revoca una sesión propia. Devuelve `true` si era la actual (el caller borra las cookies). */
  async revokeSession(p: SelfPrincipal, sessionPublicId: string): Promise<boolean> {
    const session = await this.prisma.session.findFirst({
      where: { publicId: sessionPublicId, userId: p.userId, tenantId: p.tenantId, revokedAt: null },
    });
    if (session === null) throw new NotFoundException();
    await this.sessions.revoke(session.id, "user");
    const current = session.publicId === p.sessionId;
    await this.record(p, "me.session.revoke", "success", `session:${session.publicId}`);
    return current;
  }

  async revokeOtherSessions(p: SelfPrincipal): Promise<{ revoked: number }> {
    const revoked = await this.sessions.revokeOthersForUser(p.userId, p.sessionId, "user");
    await this.record(p, "me.session.revoke-others", "success", "", String(revoked));
    return { revoked };
  }

  // ------------------------------------------------------------------ contraseña

  async changePassword(p: SelfPrincipal, current: string, next: string): Promise<void> {
    const a = await this.actor(p);
    await this.requireReauth(p, a, PASSWORD_REAUTH_SECONDS);
    const credential = await this.prisma.userCredential.findFirst({ where: { userId: a.user.id } });
    if (credential === null) throw new NotFoundException(); // cuenta federada: sin contraseña local
    // Siempre se verifica (tiempo parejo); la contraseña actual es una prueba más, además del step-up.
    const valid = await this.verifier.verify(credential.passwordHash, current);
    if (!valid) {
      await this.record(p, "me.password.change", "failure", "", "CURRENT_PASSWORD_INVALID");
      throw new ForbiddenException();
    }
    if (current === next) throw new BadRequestException();
    const verdict = await this.passwordPolicy.check(next, [
      a.user.email,
      a.user.email.split("@")[0] ?? "",
    ]);
    if (!verdict.ok) throw new PolicyViolationException("PASSWORD_POLICY", verdict.reasons);
    const passwordHash = await hashPassword(next);
    await this.prisma.$transaction(async (tx) => {
      await tx.userCredential.update({
        where: { userId: a.user.id },
        data: { passwordHash, passwordChangedAt: this.clock.nowDate(), mustChange: false },
      });
      await this.events.emit(tx, {
        tenantId: a.tenant.id,
        type: "user.password_changed",
        subject: a.user.publicId,
        data: { id: a.user.publicId, via: "self_service" },
      });
    });
    await this.sessions.revokeOthersForUser(a.user.id, p.sessionId, "password_changed");
    await this.notifications.send({
      channel: "email",
      to: a.user.email,
      template: "password-changed",
      tenantSlug: a.tenant.slug,
      vars: {},
    });
    await this.record(p, "me.password.change", "success");
  }
}
