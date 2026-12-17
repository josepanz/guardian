// Utilidades compartidas de las reglas de email (oleada 15a): conversión de filas Prisma al modelo
// del evaluador y búsqueda del ruleset por `code` dentro de un tenant (404 uniforme: anti-BOLA).
import type { EmailRule, EmailRuleset, PrismaClient } from "@prisma/client";
import { notFound } from "../admin/admin-support";
import type { EmailRuleData } from "./email-rule-evaluator";
import { RULESET_CODE } from "./email-rule-input";

/** Superficie de Prisma que usan las reglas de email (sirve igual para una transacción). */
export type EmailRulesDb = Pick<PrismaClient, "emailRule" | "emailRuleset">;

export const toRuleData = (r: EmailRule): EmailRuleData => ({
  id: r.publicId,
  sortKey: r.id,
  target: r.target,
  operator: r.operator,
  pattern: r.pattern,
  caseSensitive: r.caseSensitive,
  matchSubdomains: r.matchSubdomains,
  effect: r.effect,
  priority: r.priority,
  validFrom: r.validFrom,
  validUntil: r.validUntil,
  active: r.active,
  reason: r.reason,
});

/** Ruleset del tenant por `code`; 404 si no existe o está borrado (salvo `deleted`). */
export async function findRuleset(
  prisma: EmailRulesDb,
  tenantId: string,
  code: string,
  deleted = false,
): Promise<EmailRuleset> {
  if (code.length > 64 || !RULESET_CODE.test(code)) return notFound();
  const row = await prisma.emailRuleset.findFirst({
    where: { tenantId, code, ...(deleted ? { NOT: { deletedAt: null } } : { deletedAt: null }) },
  });
  return row ?? notFound();
}

/** Reglas vivas (no borradas) de un ruleset. */
export function liveRules(
  prisma: EmailRulesDb,
  tenantId: string,
  rulesetId: string,
): Promise<EmailRule[]> {
  return prisma.emailRule.findMany({ where: { tenantId, rulesetId, deletedAt: null } });
}
