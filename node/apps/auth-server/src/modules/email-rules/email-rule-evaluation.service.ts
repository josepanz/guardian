// Evaluación de un email contra un ruleset, para otros sistemas (oleada 15a). Patrón: servicio de
// lectura acotado al tenant del API Client; la respuesta lleva `version` (clave de caché) y `cacheTtl`
// sugerido. Nada se persiste ni se audita por consulta (volumen alto; el rate limit lo acota).
import { Injectable, NotFoundException } from "@nestjs/common";
import type { EmailRuleset } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { evaluateEmail, type EmailEvaluation } from "./email-rule-evaluator";
import { findRuleset, liveRules, toRuleData } from "./email-rules-support";

/** TTL de caché sugerido (s): lo permitido se puede cachear más que lo denegado; lo suspendido, poco. */
export const CACHE_TTL = { allow: 300, deny: 60, suspended: 15 } as const;

export interface EmailEvaluationResponse extends EmailEvaluation {
  readonly cacheTtl: number;
}

@Injectable()
export class EmailRuleEvaluationService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  /**
   * 404 genérico si el ruleset no existe, está borrado, es de otro tenant o (con `ownerClients`
   * definido) el cliente que consulta no es uno de sus dueños: los cuatro casos son indistinguibles.
   */
  async evaluate(
    tenantId: string,
    code: string,
    email: string,
    callerClientId: string,
  ): Promise<EmailEvaluationResponse> {
    const ruleset = await this.load(tenantId, code);
    if (ruleset === null) throw new NotFoundException();
    if (ruleset.ownerClients.length > 0 && !ruleset.ownerClients.includes(callerClientId)) {
      throw new NotFoundException();
    }
    const result = await this.decide(tenantId, ruleset, email);
    const cacheTtl =
      result.reason === "ruleset-suspended"
        ? CACHE_TTL.suspended
        : result.decision === "allow"
          ? CACHE_TTL.allow
          : CACHE_TTL.deny;
    return { ...result, cacheTtl };
  }

  /**
   * Evaluación interna (flujos propios de guardian, sin HTTP ni dueños): `null` si el ruleset no
   * existe o está borrado (el llamador decide qué hacer: en `enforce`, fallo cerrado).
   */
  async evaluateInternal(
    tenantId: string,
    code: string,
    email: string,
  ): Promise<EmailEvaluation | null> {
    const ruleset = await this.load(tenantId, code);
    return ruleset === null ? null : this.decide(tenantId, ruleset, email);
  }

  private async load(tenantId: string, code: string): Promise<EmailRuleset | null> {
    try {
      return await findRuleset(this.prisma, tenantId, code);
    } catch (e) {
      if (e instanceof NotFoundException) return null;
      throw e;
    }
  }

  private async decide(
    tenantId: string,
    ruleset: EmailRuleset,
    email: string,
  ): Promise<EmailEvaluation> {
    const rules =
      ruleset.status === "suspended"
        ? []
        : (await liveRules(this.prisma, tenantId, ruleset.id)).map(toRuleData);
    return evaluateEmail(rules, email, {
      mode: ruleset.mode,
      aliasPolicy: ruleset.aliasPolicy,
      suspended: ruleset.status === "suspended",
      version: ruleset.version,
      now: this.clock.nowDate(),
    });
  }
}
