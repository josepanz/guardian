// Ciclo de vida de la cuenta `internal`: registro, verificación de email y reset de contraseña.
// Patrón: servicio de aplicación (orquesta política, tokens de un solo uso, notificaciones y
// auditoría). Reglas:
//  - Anti-enumeración: registro y pedido de reset responden igual exista o no la cuenta; el aviso
//    real va por email (`account-exists` / enlace de reset). El hash de la contraseña se calcula
//    siempre y TODO lo que solo existe para una cuenta real (alta, token, correo, auditoría) corre
//    fuera de la respuesta (`DetachedTasks`), para no filtrar existencia por tiempo: con SMTP real
//    enviar un correo cuesta cientos de ms que una cuenta inexistente no paga.
//  - Tokens de un solo uso con HMAC con clave (UserTokenService); el enlace lleva el token y el
//    tenant, nunca el email.
//  - El reset invalida TODAS las sesiones y refresh tokens del usuario y reinicia el lockout.
import { Inject, Injectable, NotFoundException, BadRequestException } from "@nestjs/common";
import type { IdentitySource, Tenant, User } from "@prisma/client";
import { hashPassword } from "@josepanz/guardian-core";
import { DetachedTasks } from "../../common/detached-tasks";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { AttributesService, toJson, type SelfFieldView } from "../attributes/attributes.service";
import { EmailRuleFlowsService } from "../email-rules/email-rule-flows.service";
import { asConfig, cfgBool, cfgObject } from "../identity/source-config";
import { LegalService, toPublic, type LegalDocumentPublic } from "../legal/legal.service";
import { NotificationPort } from "../notifications/notification.port";
import { SessionService } from "../session/session.service";
import { TenantService } from "../tenants/tenant.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { PasswordPolicyService } from "./password-policy.service";
import { UserTokenService } from "./user-token.service";

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;

function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}

@Injectable()
export class AccountService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly tenants: TenantService,
    private readonly policy: PasswordPolicyService,
    private readonly tokens: UserTokenService,
    private readonly notifications: NotificationPort,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
    private readonly emailFlows: EmailRuleFlowsService,
    private readonly events: WebhookEventsService,
    private readonly legal: LegalService,
    private readonly detached: DetachedTasks,
    private readonly attributeDefs: AttributesService,
  ) {}

  private async tenantOr404(slug: string): Promise<Tenant> {
    const tenant = await this.tenants.findActiveBySlug(slug);
    if (tenant === null) throw new NotFoundException();
    return tenant;
  }

  private link(path: string, tenant: Tenant, token: string): string {
    const url = new URL(`${this.config.oauth.loginUiUrl}${path}`);
    url.searchParams.set("tenant", tenant.slug);
    url.searchParams.set("token", token);
    return url.toString();
  }

  private auditUser(tenant: Tenant, user: User | null, action: string, reason = ""): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${tenant.publicId}`,
      tenantId: tenant.id,
      actor: user === null ? "anonymous" : `user:${user.publicId}`,
      action,
      resource: user === null ? "" : `user:${user.publicId}`,
      outcome: "success",
      reason,
    });
  }

  /** Fuente `internal` habilitada del tenant (donde viven las cuentas con contraseña local). */
  private internalSource(tenantId: string): Promise<IdentitySource | null> {
    return this.prisma.identitySource.findFirst({
      where: { tenantId, kind: "internal", enabled: true },
      orderBy: { priority: "asc" },
    });
  }

  /**
   * Documentos legales vigentes que el registro muestra (casillas de los bloqueantes). Solo si el
   * registro está habilitado (igual que `register`: si no, 404): nada se revela de más.
   */
  async legalDocuments(slug: string): Promise<{ readonly documents: LegalDocumentPublic[] }> {
    const tenant = await this.tenantOr404(slug);
    const registration = cfgObject(asConfig(tenant.settings), "registration");
    if (cfgBool(registration, "enabled") !== true) throw new NotFoundException();
    return { documents: (await this.legal.current(tenant.id)).map(toPublic) };
  }

  /** Campos extensibles obligatorios `editableBy: self` que pide el alta (mismo 404 que `register`). */
  async registrationFields(slug: string): Promise<{
    readonly fields: readonly SelfFieldView[];
  }> {
    const tenant = await this.tenantOr404(slug);
    const registration = cfgObject(asConfig(tenant.settings), "registration");
    if (cfgBool(registration, "enabled") !== true) throw new NotFoundException();
    const { fields } = (await this.attributeDefs.forEntity(tenant.id, "user")).selfView({});
    return { fields: fields.filter((f) => f.required) };
  }

  /** Registro: apagado por defecto por tenant (`settings.registration.enabled`). */
  async register(
    slug: string,
    input: {
      email: string;
      password: string;
      displayName?: string | undefined;
      acceptedDocuments?: readonly string[] | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<void> {
    const tenant = await this.tenantOr404(slug);
    const registration = cfgObject(asConfig(tenant.settings), "registration");
    const source = await this.internalSource(tenant.id);
    if (cfgBool(registration, "enabled") !== true || source === null) throw new NotFoundException();

    const email = input.email.trim().toLowerCase();
    if (!EMAIL.test(email)) throw new BadRequestException();
    // Casillas obligatorias de los documentos legales: se exigen igual exista o no la cuenta.
    const legalDocs = await this.legal.requireForRegistration(tenant.id, input.acceptedDocuments);
    const verdict = await this.policy.check(input.password, [email, email.split("@")[0] ?? ""]);
    if (!verdict.ok) throw new PolicyViolationException("PASSWORD_POLICY", verdict.reasons);
    // Atributos extensibles del alta (oleada 22): se validan ANTES de responder y no dependen de que
    // la cuenta exista (el 422 es igual para todos: no filtra nada). Solo `editableBy: self`.
    const initialAttributes = (await this.attributeDefs.forEntity(tenant.id, "user")).initial(
      input.attributes,
      "self",
    );
    const passwordHash = await hashPassword(input.password); // siempre: parejo exista o no la cuenta

    // Reglas de email propias del tenant (oleada 16a). En `enforce` un email no permitido responde
    // IGUAL que uno aceptado (202, anti-enumeración): no se crea nada ni se envía nada.
    if ((await this.emailFlows.check(tenant, "register", email)) === "deny") return;

    await this.detached.run("register", async () => {
      const existing = await this.prisma.user.findFirst({ where: { tenantId: tenant.id, email } });
      if (existing !== null) {
        await this.notifications.send({
          channel: "email",
          to: email,
          template: "account-exists",
          tenantSlug: tenant.slug,
          vars: { link: `${this.config.oauth.loginUiUrl}/reset?tenant=${tenant.slug}` },
        });
        return;
      }
      let user: User;
      try {
        user = await this.prisma.$transaction(async (tx) => {
          const created = await tx.user.create({
            data: {
              tenantId: tenant.id,
              identitySourceId: source.id,
              email,
              emailVerified: false,
              displayName:
                input.displayName?.trim() === "" ? null : (input.displayName?.trim() ?? null),
              status: "pending",
              attributes: toJson(initialAttributes),
            },
          });
          await tx.userCredential.create({ data: { userId: created.id, passwordHash } });
          await tx.tenantMembership.create({ data: { tenantId: tenant.id, userId: created.id } });
          await this.legal.recordIn(tx, {
            tenantId: tenant.id,
            user: created,
            docs: legalDocs,
            via: "register",
          });
          await this.events.emit(tx, {
            tenantId: tenant.id,
            type: "user.created",
            subject: created.publicId,
            data: {
              id: created.publicId,
              email: created.email,
              displayName: created.displayName,
              status: created.status,
              emailVerified: created.emailVerified,
              origin: "self_registration",
              attributes: initialAttributes,
            },
          });
          return created;
        });
      } catch (e) {
        if (isUniqueViolation(e)) return; // carrera con otro alta del mismo email: respuesta idéntica
        throw e;
      }
      const token = await this.tokens.issue(tenant.id, user.id, "email_verification");
      await this.notifications.send({
        channel: "email",
        to: email,
        template: "email-verification",
        tenantSlug: tenant.slug,
        vars: { link: this.link("/verify-email", tenant, token) },
      });
      await this.auditUser(tenant, user, "register");
    });
  }

  /** Verifica el email con el token de un solo uso y activa la cuenta pendiente. */
  async verifyEmail(slug: string, token: string): Promise<void> {
    const tenant = await this.tenantOr404(slug);
    const consumed = await this.tokens.consume(tenant.id, "email_verification", token);
    if (consumed === null) throw new BadRequestException();
    const user = await this.prisma.user.findFirst({
      where: { id: consumed.userId, tenantId: tenant.id, deletedAt: null },
    });
    if (user === null) throw new BadRequestException();
    const status = user.status === "pending" ? "active" : user.status;
    await this.prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: user.id },
        data: { emailVerified: true, ...(user.status === "pending" ? { status: "active" } : {}) },
      });
      await this.events.emit(tx, {
        tenantId: tenant.id,
        type: "user.email_verified",
        subject: user.publicId,
        data: { id: user.publicId, status },
      });
    });
    await this.auditUser(tenant, user, "verify-email");
  }

  /** Pedido de reset: respuesta idéntica exista o no la cuenta; el enlace va por notificación. */
  async requestPasswordReset(slug: string, rawEmail: string): Promise<void> {
    const tenant = await this.tenantOr404(slug);
    const email = rawEmail.trim().toLowerCase();
    await this.detached.run("password-reset", async () => {
      const user = await this.prisma.user.findFirst({
        where: { tenantId: tenant.id, email, status: "active", deletedAt: null },
      });
      const credential =
        user === null
          ? null
          : await this.prisma.userCredential.findFirst({ where: { userId: user.id } });
      if (user === null || credential === null) return;
      const token = await this.tokens.issue(tenant.id, user.id, "password_reset");
      await this.notifications.send({
        channel: "email",
        to: user.email,
        template: "password-reset",
        tenantSlug: tenant.slug,
        vars: { link: this.link("/reset", tenant, token) },
      });
      await this.auditUser(tenant, user, "password-reset-requested");
    });
  }

  /** Cambia la contraseña con el token de un solo uso e invalida todas las sesiones. */
  async confirmPasswordReset(slug: string, token: string, newPassword: string): Promise<void> {
    const tenant = await this.tenantOr404(slug);
    const pending = await this.tokens.peek(tenant.id, "password_reset", token);
    if (pending === null) throw new BadRequestException();
    const user = await this.prisma.user.findFirst({
      where: { id: pending.userId, tenantId: tenant.id, deletedAt: null },
    });
    if (user === null) throw new BadRequestException();
    const verdict = await this.policy.check(newPassword, [
      user.email,
      user.email.split("@")[0] ?? "",
    ]);
    if (!verdict.ok) throw new PolicyViolationException("PASSWORD_POLICY", verdict.reasons);
    const passwordHash = await hashPassword(newPassword);
    const consumed = await this.tokens.consume(tenant.id, "password_reset", token);
    if (consumed === null) throw new BadRequestException();
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.userCredential.upsert({
        where: { userId: user.id },
        create: { userId: user.id, passwordHash, passwordChangedAt: now },
        update: { passwordHash, passwordChangedAt: now, mustChange: false },
      });
      await tx.user.update({
        where: { id: user.id },
        data: { failedLoginCount: 0, lockedUntil: null },
      });
      await this.events.emit(tx, {
        tenantId: tenant.id,
        type: "user.password_changed",
        subject: user.publicId,
        data: { id: user.publicId, via: "reset" },
      });
      if (user.lockedUntil !== null && user.lockedUntil.getTime() > now.getTime()) {
        await this.events.emit(tx, {
          tenantId: tenant.id,
          type: "user.unlocked",
          subject: user.publicId,
          data: { id: user.publicId, reason: "password_reset" },
        });
      }
    });
    await this.sessions.revokeAllForUser(user.id, "password_changed");
    await this.notifications.send({
      channel: "email",
      to: user.email,
      template: "password-changed",
      tenantSlug: tenant.slug,
      vars: {},
    });
    await this.auditUser(tenant, user, "password-reset");
  }
}
