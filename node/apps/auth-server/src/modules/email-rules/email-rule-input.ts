// Validación y normalización de la entrada de una regla de email (oleada 15a). Patrón: función
// pura que devuelve la regla normalizada o una lista CERRADA de códigos de problema (nunca el valor
// recibido). La usan la API de administración (alta/edición), la importación CSV y `validate-pattern`.
import { isValidRegex, MAX_PATTERN_LENGTH } from "../jit/rule-matcher";
import { normalizeDomain, normalizeEmail } from "./email-normalizer";
import type { EmailRuleEffect, EmailRuleOperator, EmailRuleTarget } from "./email-rule-evaluator";

export const RULE_TARGETS: readonly EmailRuleTarget[] = ["domain", "email"];
export const RULE_OPERATORS: readonly EmailRuleOperator[] = [
  "equals",
  "not_equals",
  "suffix",
  "glob",
  "regex",
];
export const RULE_EFFECTS: readonly EmailRuleEffect[] = ["allow", "deny"];
export const MAX_PRIORITY = 100_000;
export const DEFAULT_PRIORITY = 100;
export const MAX_DESCRIPTION = 500;
export const MAX_REASON = 255;
export const MAX_RULES_PER_RULESET = 5000;
export const RULESET_CODE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

export interface RuleInput {
  readonly target: string;
  readonly operator: string;
  readonly pattern: string;
  readonly effect: string;
  readonly caseSensitive?: boolean | undefined;
  readonly matchSubdomains?: boolean | undefined;
  readonly priority?: number | undefined;
  readonly validFrom?: Date | null | undefined;
  readonly validUntil?: Date | null | undefined;
  readonly active?: boolean | undefined;
  readonly description?: string | null | undefined;
  readonly reason?: string | null | undefined;
}

export interface NormalizedRule {
  readonly target: EmailRuleTarget;
  readonly operator: EmailRuleOperator;
  readonly pattern: string;
  readonly effect: EmailRuleEffect;
  readonly caseSensitive: boolean;
  readonly matchSubdomains: boolean;
  readonly priority: number;
  readonly validFrom: Date | null;
  readonly validUntil: Date | null;
  readonly active: boolean;
  readonly description: string | null;
  readonly reason: string | null;
}

export type RuleCheck =
  | { readonly ok: true; readonly rule: NormalizedRule }
  | { readonly ok: false; readonly problems: readonly string[] };

const GLOB_DOMAIN = /^[a-z0-9.*?-]+$/;
const CONTROL = new RegExp("[\\x00-\\x1f\\x7f-\\x9f" + String.fromCharCode(0x2028, 0x2029) + "]");
const NON_ASCII = new RegExp("[^\\x00-\\x7f]");

const includes = <T extends string>(list: readonly T[], v: string): v is T =>
  (list as readonly string[]).includes(v);

/** Normaliza el patrón según target/operador; `undefined` si es inválido. */
function normalizePattern(
  target: EmailRuleTarget,
  operator: EmailRuleOperator,
  raw: string,
): string | undefined {
  const pattern = raw.trim();
  if (pattern.length === 0 || pattern.length > MAX_PATTERN_LENGTH || CONTROL.test(pattern)) {
    return undefined;
  }
  if (operator === "regex") return isValidRegex(pattern) ? pattern : undefined;
  if (target === "domain") {
    if (operator === "equals" || operator === "not_equals") return normalizeDomain(pattern);
    if (operator === "suffix") {
      // Sufijo de dominio: puede empezar con punto (`.example.com`) o ser un fragmento.
      const dot = pattern.startsWith(".");
      const body = (dot ? pattern.slice(1) : pattern).toLowerCase();
      const ascii = NON_ASCII.test(body) ? normalizeDomain(body) : body;
      if (ascii === undefined || !/^[a-z0-9.-]+$/.test(ascii)) return undefined;
      return dot ? `.${ascii}` : ascii;
    }
    // glob de dominio: solo ASCII (un glob no se puede pasar a punycode de forma segura).
    const lower = pattern.toLowerCase();
    return GLOB_DOMAIN.test(lower) ? lower : undefined;
  }
  // target email
  if (operator === "equals" || operator === "not_equals") {
    return normalizeEmail(pattern)?.email;
  }
  // suffix/glob sobre el email completo: si hay `@` y el dominio literal es IDN, se pasa a punycode.
  const at = pattern.lastIndexOf("@");
  if (at >= 0) {
    const tail = pattern.slice(at + 1);
    if (NON_ASCII.test(tail)) {
      if (/[*?]/.test(tail)) return undefined;
      const ascii = normalizeDomain(tail);
      return ascii === undefined ? undefined : `${pattern.slice(0, at + 1)}${ascii}`;
    }
  } else if (NON_ASCII.test(pattern)) {
    return undefined;
  }
  return pattern;
}

export function checkRule(input: RuleInput): RuleCheck {
  const problems: string[] = [];
  if (!includes(RULE_TARGETS, input.target)) problems.push("target");
  if (!includes(RULE_OPERATORS, input.operator)) problems.push("operator");
  if (!includes(RULE_EFFECTS, input.effect)) problems.push("effect");
  if (problems.length > 0) return { ok: false, problems };
  const target = input.target as EmailRuleTarget;
  const operator = input.operator as EmailRuleOperator;
  const effect = input.effect as EmailRuleEffect;
  const pattern = normalizePattern(target, operator, input.pattern);
  if (pattern === undefined) problems.push("pattern");
  const matchSubdomains = input.matchSubdomains ?? false;
  if (
    matchSubdomains &&
    !(target === "domain" && (operator === "equals" || operator === "not_equals"))
  ) {
    problems.push("matchSubdomains");
  }
  const priority = input.priority ?? DEFAULT_PRIORITY;
  if (!Number.isInteger(priority) || priority < 0 || priority > MAX_PRIORITY) {
    problems.push("priority");
  }
  const validFrom = input.validFrom ?? null;
  const validUntil = input.validUntil ?? null;
  for (const d of [validFrom, validUntil]) {
    if (d !== null && Number.isNaN(d.getTime())) problems.push("validity");
  }
  if (validFrom !== null && validUntil !== null && validUntil.getTime() <= validFrom.getTime()) {
    problems.push("validity");
  }
  const description = input.description ?? null;
  if (description !== null && (description.length > MAX_DESCRIPTION || CONTROL.test(description))) {
    problems.push("description");
  }
  const reason = input.reason ?? null;
  if (reason !== null && (reason.length > MAX_REASON || CONTROL.test(reason))) {
    problems.push("reason");
  }
  if (problems.length > 0 || pattern === undefined) {
    return { ok: false, problems: [...new Set(problems)] };
  }
  return {
    ok: true,
    rule: {
      target,
      operator,
      pattern,
      effect,
      caseSensitive: input.caseSensitive ?? false,
      matchSubdomains,
      priority,
      validFrom,
      validUntil,
      active: input.active ?? true,
      description: description === null || description === "" ? null : description,
      reason: reason === null || reason.trim() === "" ? null : reason.trim(),
    },
  };
}

/** Clave de unicidad de una regla viva: (target, operator, lower(pattern)). */
export const ruleKey = (r: Pick<NormalizedRule, "target" | "operator" | "pattern">): string =>
  `${r.target}\u0000${r.operator}\u0000${r.pattern.toLowerCase()}`;
