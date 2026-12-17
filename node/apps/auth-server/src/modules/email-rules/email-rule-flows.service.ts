// Reglas de email en los flujos propios de guardian (oleada 16a): auto-registro público y alta de
// usuario por la API de administración. Patrón: servicio de aplicación sobre el evaluador interno (sin
// HTTP). `enforce` rechaza; `shadow` registra lo que habría rechazado y deja pasar; `off` (o sin
// configuración) no hace nada. Fallo cerrado: en `enforce`, un ruleset inexistente o un error al
// evaluar rechaza (y deja un log de error de configuración); en `shadow` deja pasar. El email nunca
// sale en claro de acá: auditoría y logs llevan solo un HMAC con clave truncado.
import { Injectable, Logger } from "@nestjs/common";
import type { Prisma, Tenant } from "@prisma/client";
import { b64uEncode, hmacSha256, lp, wipe } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { updateTenantSettings } from "../tenants/tenant-settings";
import { EmailRuleEvaluationService } from "./email-rule-evaluation.service";
import {
  type EmailFlowName,
  type EmailFlowsConfig,
  FLOW_NAMES,
  parseFlow,
  parseFlows,
} from "./email-rule-flows";
import { findRuleset } from "./email-rules-support";

export type FlowVerdict = "allow" | "deny";

export interface FlowActor {
  /** Valor de `actor` del evento de auditoría (`anonymous` o `user:<id>`). */
  readonly actor: string;
}

@Injectable()
export class EmailRuleFlowsService {
  private readonly logger = new Logger(EmailRuleFlowsService.name);

  constructor(
    private readonly evaluation: EmailRuleEvaluationService,
    private readonly audit: AuditService,
    private readonly keys: KeyRingService,
    private readonly prisma: PrismaService,
  ) {}

  /** Configuración vigente de los flujos de un tenant. */
  async config(tenantId: string): Promise<EmailFlowsConfig> {
    const row = await this.prisma.tenant.findFirst({ where: { id: tenantId } });
    return parseFlows(row?.settings);
  }

  /**
   * Reemplaza la configuración de flujos del tenant (un flujo ausente queda sin regla). Cada flujo
   * debe tener el formato válido y, salvo en `off`, apuntar a un ruleset vivo del tenant (422).
   */
  async put(
    admin: AdminPrincipal,
    input: Readonly<Partial<Record<EmailFlowName, unknown>>>,
  ): Promise<EmailFlowsConfig> {
    const doc: Partial<Record<EmailFlowName, { ruleset: string; mode: string }>> = {};
    const problems: string[] = [];
    for (const name of FLOW_NAMES) {
      if (input[name] === undefined) continue;
      const flow = parseFlow(input[name]);
      if (flow === undefined) {
        problems.push(name);
        continue;
      }
      if (flow.mode !== "off") {
        try {
          await findRuleset(this.prisma, admin.tenantId, flow.ruleset);
        } catch {
          problems.push(`${name}.ruleset`);
          continue;
        }
      }
      doc[name] = { ruleset: flow.ruleset, mode: flow.mode };
    }
    if (problems.length > 0)
      throw new PolicyViolationException("EMAIL_RULES_FLOWS_INVALID", problems);
    await updateTenantSettings(this.prisma, admin.tenantId, (current) => ({
      ...(current as Prisma.InputJsonObject),
      emailRules: doc,
    }));
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.email-rules.flows-update",
      resource: `tenant:${admin.tenantPublicId}`,
      outcome: "success",
      code: "EMAIL_RULES_FLOWS_CHANGED",
    });
    return this.config(admin.tenantId);
  }

  /** HMAC con clave del email (por tenant), truncado a 16 hex: correlaciona sin revelar la dirección. */
  hashEmail(tenantId: string, email: string): string {
    const key = this.keys.ring.derive(
      "session",
      this.keys.ring.activeVersion(),
      ["kind:email-audit"],
      "issue",
    );
    try {
      const mac = hmacSha256(key, lp(`${tenantId}\u0000${email.trim().toLowerCase()}`));
      return Buffer.from(b64uEncode(mac), "base64url").toString("hex").slice(0, 16);
    } finally {
      wipe(key);
    }
  }

  private record(
    tenant: Pick<Tenant, "id" | "publicId">,
    flow: EmailFlowName,
    actor: string,
    code: "EMAIL_RULES_FLOW_BLOCKED" | "EMAIL_RULES_FLOW_SHADOW" | "EMAIL_RULES_FLOW_CONFIG_ERROR",
    ruleset: string,
    emailHash: string,
    matchedBy: string,
  ): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${tenant.publicId}`,
      tenantId: tenant.id,
      actor,
      action: `email-rules.flow.${flow}`,
      resource: `email-rules:${ruleset}`,
      outcome: code === "EMAIL_RULES_FLOW_SHADOW" ? "success" : "denied",
      code,
      detail: { flow, resourceId: ruleset, emailHash, matchedBy },
    });
  }

  /**
   * Veredicto para `email` en el `flow` del tenant. `deny` solo en `enforce`; en cualquier otro caso
   * `allow` (con auditoría si en `shadow` habría rechazado).
   */
  async check(
    tenant: Pick<Tenant, "id" | "publicId" | "settings">,
    flow: EmailFlowName,
    email: string,
    actor = "anonymous",
  ): Promise<FlowVerdict> {
    const cfg = parseFlows(tenant.settings)[flow];
    if (cfg === undefined || cfg.mode === "off") return "allow";
    const enforce = cfg.mode === "enforce";
    const emailHash = this.hashEmail(tenant.id, email);
    let result;
    try {
      result = await this.evaluation.evaluateInternal(tenant.id, cfg.ruleset, email);
    } catch (e) {
      this.logger.error(
        `Error al evaluar el ruleset "${cfg.ruleset}" del flujo ${flow} (tenant ${tenant.publicId}): ${e instanceof Error ? e.name : "error"}`,
      );
      if (enforce) {
        await this.record(
          tenant,
          flow,
          actor,
          "EMAIL_RULES_FLOW_CONFIG_ERROR",
          cfg.ruleset,
          emailHash,
          "error",
        );
      }
      return enforce ? "deny" : "allow";
    }
    if (result === null) {
      this.logger.error(
        `Error de configuración: el ruleset "${cfg.ruleset}" del flujo ${flow} no existe (tenant ${tenant.publicId}, modo ${cfg.mode})`,
      );
      await this.record(
        tenant,
        flow,
        actor,
        "EMAIL_RULES_FLOW_CONFIG_ERROR",
        cfg.ruleset,
        emailHash,
        "missing-ruleset",
      );
      return enforce ? "deny" : "allow";
    }
    if (result.decision === "allow") return "allow";
    await this.record(
      tenant,
      flow,
      actor,
      enforce ? "EMAIL_RULES_FLOW_BLOCKED" : "EMAIL_RULES_FLOW_SHADOW",
      cfg.ruleset,
      emailHash,
      result.matchedBy,
    );
    return enforce ? "deny" : "allow";
  }
}
