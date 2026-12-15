// Evaluación de un email contra un ruleset, para otros sistemas (oleada 15a). Patrón: servicio de
// lectura acotado al tenant del API Client; la respuesta lleva `version` (clave de caché) y `cacheTtl`
// sugerido. Nada se persiste ni se audita por consulta (volumen alto; el rate limit lo acota).
import { Injectable, NotFoundException } from "@nestjs/common";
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

  /** 404 genérico si el ruleset no existe, está borrado o es de otro tenant. */
  async evaluate(tenantId: string, code: string, email: string): Promise<EmailEvaluationResponse> {
    let ruleset;
    try {
      ruleset = await findRuleset(this.prisma, tenantId, code);
    } catch {
      throw new NotFoundException();
    }
    const rules =
      ruleset.status === "suspended"
        ? []
        : (await liveRules(this.prisma, tenantId, ruleset.id)).map(toRuleData);
    const result = evaluateEmail(rules, email, {
      mode: ruleset.mode,
      suspended: ruleset.status === "suspended",
      version: ruleset.version,
      now: this.clock.nowDate(),
    });
    const cacheTtl =
      result.reason === "ruleset-suspended"
        ? CACHE_TTL.suspended
        : result.decision === "allow"
          ? CACHE_TTL.allow
          : CACHE_TTL.deny;
    return { ...result, cacheTtl };
  }
}
