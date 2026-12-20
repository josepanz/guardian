// Resolución de usuarios de fuentes externas (LDAP, OIDC, verificador remoto, emisor de confianza)
// con aprovisionamiento JIT. Patrón: servicio de dominio compartido por todas las fuentes.
//  - Usuario ya vinculado (tenant + fuente + id externo): se devuelve si está activo.
//  - Si no existe: el ruleset de la fuente decide (allow/deny por email o dominio, RE2). Sin
//    regla que lo permita se rechaza (`jit.defaultEffect` puede cambiarlo, explícito).
//  - NUNCA se vincula a una cuenta preexistente por coincidencia de email (toma de cuenta por un
//    IdP que afirma un email ajeno): el conflicto se rechaza y queda en la auditoría.
//  - El alta (usuario + membresía) es una sola transacción.
import { Injectable } from "@nestjs/common";
import type { IdentitySource, User } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { asConfig, cfgBool, cfgObject, cfgString } from "../identity/source-config";
import { IdentityMappingService } from "./identity-mapping.service";
import { evaluateRules, type RuleEffect } from "./rule-matcher";

export interface ExternalProfile {
  /** Identificador estable del usuario en la fuente (`sub`, `uid`...). */
  readonly subject: string;
  readonly email?: string | undefined;
  readonly emailVerified?: boolean | undefined;
  readonly displayName?: string | undefined;
  /**
   * Atributos o claims de la fuente (grupos, departamento...) para las reglas `map`; se normalizan
   * (solo texto, números y booleanos) antes de evaluarlas. Ausente = sin atributos.
   */
  readonly attributes?: Readonly<Record<string, unknown>> | undefined;
}

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;

function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}

@Injectable()
export class ExternalUserResolver {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly mapping: IdentityMappingService,
    private readonly events: WebhookEventsService,
  ) {}

  private async deny(source: IdentitySource, reason: string): Promise<null> {
    await this.audit.recordSafe({
      scope: `scope:global`,
      tenantId: source.tenantId,
      actor: "anonymous",
      action: "jit",
      resource: `identity-source:${source.publicId}`,
      outcome: "denied",
      reason,
    });
    return null;
  }

  async resolve(source: IdentitySource, profile: ExternalProfile): Promise<User | null> {
    if (profile.subject === "") return null;
    const linked = await this.prisma.user.findFirst({
      where: {
        tenantId: source.tenantId,
        identitySourceId: source.id,
        externalId: profile.subject,
        deletedAt: null,
      },
    });
    if (linked !== null) {
      if (linked.status !== "active") return null;
      await this.mapping.sync(source, linked, profile.attributes); // resincroniza en cada login
      return linked;
    }

    const email = profile.email?.trim().toLowerCase();
    if (email === undefined || !EMAIL.test(email)) return this.deny(source, "JIT_NO_EMAIL");
    const jit = cfgObject(asConfig(source.config), "jit");
    if (cfgBool(jit, "enabled") === false) return this.deny(source, "JIT_DISABLED");
    const rules = await this.prisma.identitySourceRule.findMany({
      where: { identitySourceId: source.id, tenantId: source.tenantId },
    });
    const fallback: RuleEffect = cfgString(jit, "defaultEffect") === "allow" ? "allow" : "deny";
    const decision = evaluateRules(rules, email, fallback);
    if (decision.effect !== "allow") return this.deny(source, "JIT_RULE_DENIED");

    const taken = await this.prisma.user.findFirst({
      where: { tenantId: source.tenantId, email },
    });
    if (taken !== null) return this.deny(source, "JIT_EMAIL_CONFLICT");
    try {
      const created = await this.prisma.$transaction(async (tx) => {
        const user = await tx.user.create({
          data: {
            tenantId: source.tenantId,
            identitySourceId: source.id,
            externalId: profile.subject,
            email,
            emailVerified: profile.emailVerified === true,
            displayName: profile.displayName ?? null,
            status: "active",
          },
        });
        await tx.tenantMembership.create({ data: { tenantId: source.tenantId, userId: user.id } });
        await this.events.emit(tx, {
          tenantId: source.tenantId,
          type: "user.created",
          subject: user.publicId,
          data: {
            id: user.publicId,
            email: user.email,
            displayName: user.displayName,
            status: user.status,
            emailVerified: user.emailVerified,
            origin: "jit",
          },
        });
        return user;
      });
      await this.audit.recordSafe({
        scope: `scope:global`,
        tenantId: source.tenantId,
        actor: `user:${created.publicId}`,
        action: "jit",
        resource: `identity-source:${source.publicId}`,
        outcome: "success",
        reason: "JIT_PROVISIONED",
      });
      await this.mapping.sync(source, created, profile.attributes);
      return created;
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
      return this.deny(source, "JIT_EMAIL_CONFLICT");
    }
  }
}
