// Evaluador de reglas de email (oleada 15a). Patrón: núcleo puro y determinista, sin E/S — lo usan
// la API de evaluación, el "probar email" del panel y el análisis de reglas sin efecto. Comparte la
// semántica de `jit/rule-matcher.ts` (glob iterativo, RE2 anti-ReDoS, primera coincidencia gana, deny
// antes que allow a igual prioridad) y le suma: normalización de la dirección, operador `not_equals`,
// `caseSensitive`, `matchSubdomains`, vigencia [validFrom, validUntil) y el modo del ruleset.
//
// Decisión: (1) dirección malformada -> deny `malformed`; (2) ruleset suspendido -> allow
// `ruleset-suspended` (interruptor de emergencia: la validación se apaga sin tocar las reglas, se
// comprueba ANTES que la dirección para que el apagado sea total); (3) candidatas = activas y vigentes;
// (4) orden: prioridad asc, deny antes que allow, luego id; la primera que coincide decide; (5) sin
// coincidencia rige el default del modo (allowlist -> deny, denylist -> allow). Fallo cerrado: una
// regex que no compila no puede habilitar nada (allow = no coincide) y una `deny` inválida bloquea.
import { globMatch, MAX_PATTERN_LENGTH, regexMatches } from "../jit/rule-matcher";
import { normalizeEmail, type NormalizedEmail } from "./email-normalizer";

export type EmailRulesetMode = "allowlist" | "denylist";
export type EmailRuleTarget = "domain" | "email";
export type EmailRuleOperator = "equals" | "not_equals" | "suffix" | "glob" | "regex";
export type EmailRuleEffect = "allow" | "deny";
export type EmailDecision = "allow" | "deny";
export type EmailDecisionReason = "rule" | "default" | "malformed" | "ruleset-suspended";

export interface EmailRuleData {
  /** Id público de la regla (el que sale en las respuestas). */
  readonly id: string;
  /** Desempate estable (id interno, UUID v7: ordena por creación). */
  readonly sortKey: string;
  readonly target: EmailRuleTarget;
  readonly operator: EmailRuleOperator;
  readonly pattern: string;
  readonly caseSensitive: boolean;
  readonly matchSubdomains: boolean;
  readonly effect: EmailRuleEffect;
  readonly priority: number;
  readonly validFrom: Date | null;
  readonly validUntil: Date | null;
  readonly active: boolean;
}

export type TraceStatus =
  | "matched"
  | "no_match"
  | "invalid_pattern"
  | "inactive"
  | "not_yet_valid"
  | "expired"
  | "not_reached";

export interface TraceEntry {
  readonly ruleId: string;
  readonly priority: number;
  readonly effect: EmailRuleEffect;
  readonly status: TraceStatus;
}

export interface EmailEvaluation {
  readonly decision: EmailDecision;
  readonly reason: EmailDecisionReason;
  readonly ruleId?: string;
  readonly version: number;
  /** Solo con `trace: true`. */
  readonly trace?: readonly TraceEntry[];
}

export const defaultDecision = (mode: EmailRulesetMode): EmailDecision =>
  mode === "allowlist" ? "deny" : "allow";

/** Orden de evaluación: prioridad asc, `deny` antes que `allow`, luego id. */
export function compareRules(a: EmailRuleData, b: EmailRuleData): number {
  if (a.priority !== b.priority) return a.priority - b.priority;
  if (a.effect !== b.effect) return a.effect === "deny" ? -1 : 1;
  return a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0;
}

function windowStatus(
  rule: EmailRuleData,
  now: Date,
): "ok" | "inactive" | "not_yet_valid" | "expired" {
  if (!rule.active) return "inactive";
  if (rule.validFrom !== null && now < rule.validFrom) return "not_yet_valid";
  if (rule.validUntil !== null && now >= rule.validUntil) return "expired";
  return "ok";
}

/** `true`/`false`; `undefined` si la regex no compila (el llamador falla cerrado). */
export function ruleMatches(rule: EmailRuleData, email: NormalizedEmail): boolean | undefined {
  const raw = rule.target === "domain" ? email.domain : email.email;
  if (rule.pattern.length > MAX_PATTERN_LENGTH) return undefined;
  const fold = !rule.caseSensitive;
  const value = fold ? raw.toLowerCase() : raw;
  const pattern = fold ? rule.pattern.toLowerCase() : rule.pattern;
  const equals = (): boolean =>
    value === pattern ||
    (rule.target === "domain" && rule.matchSubdomains && value.endsWith(`.${pattern}`));
  switch (rule.operator) {
    case "equals":
      return equals();
    case "not_equals":
      return !equals();
    case "suffix":
      return value.endsWith(pattern);
    case "glob":
      return globMatch(pattern, value);
    case "regex":
      return regexMatches(rule.pattern, raw, fold);
  }
}

export interface EvaluateOptions {
  readonly mode: EmailRulesetMode;
  readonly suspended?: boolean;
  readonly version: number;
  readonly now: Date;
  readonly trace?: boolean;
}

export function evaluateEmail(
  rules: readonly EmailRuleData[],
  rawEmail: string,
  options: EvaluateOptions,
): EmailEvaluation {
  const { version } = options;
  const done = (
    decision: EmailDecision,
    reason: EmailDecisionReason,
    extra: { ruleId?: string; trace?: TraceEntry[] } = {},
  ): EmailEvaluation => ({
    decision,
    reason,
    ...(extra.ruleId === undefined ? {} : { ruleId: extra.ruleId }),
    version,
    ...(extra.trace === undefined ? {} : { trace: extra.trace }),
  });
  if (options.suspended === true) return done("allow", "ruleset-suspended");
  const email = normalizeEmail(rawEmail);
  if (email === undefined) return done("deny", "malformed");

  const ordered = [...rules].sort(compareRules);
  const trace: TraceEntry[] = [];
  let decided: { effect: EmailRuleEffect; ruleId: string } | undefined;
  for (const rule of ordered) {
    const entry = (status: TraceStatus): void => {
      trace.push({ ruleId: rule.id, priority: rule.priority, effect: rule.effect, status });
    };
    const window = windowStatus(rule, options.now);
    if (window !== "ok") {
      entry(window);
      continue;
    }
    if (decided !== undefined) {
      entry("not_reached");
      continue;
    }
    const hit = ruleMatches(rule, email);
    if (hit === true) {
      decided = { effect: rule.effect, ruleId: rule.id };
      entry("matched");
    } else if (hit === undefined) {
      // Fallo cerrado: una deny inválida bloquea; una allow inválida no habilita nada.
      if (rule.effect === "deny") {
        decided = { effect: "deny", ruleId: rule.id };
        entry("invalid_pattern");
      } else {
        entry("invalid_pattern");
      }
    } else {
      entry("no_match");
    }
    if (options.trace !== true && decided !== undefined) break;
  }
  const extra = options.trace === true ? { trace } : {};
  return decided === undefined
    ? done(defaultDecision(options.mode), "default", extra)
    : done(decided.effect, "rule", { ruleId: decided.ruleId, ...extra });
}

// ------------------------------------------------------------ reglas sin efecto (heurística)

export type IneffectiveReason = "default-effect" | "shadowed";

export interface IneffectiveRule {
  readonly ruleId: string;
  readonly reason: IneffectiveReason;
  /** `shadowed`: la regla anterior que decide siempre en su lugar. */
  readonly shadowedBy?: string;
}

/** `earlier` coincide con TODO lo que coincide `later` (conservador: solo casos demostrables). */
function covers(earlier: EmailRuleData, later: EmailRuleData): boolean {
  // Solo una regla sin vigencia acotada y insensible a mayúsculas cubre con certeza.
  if (earlier.caseSensitive || earlier.validFrom !== null || earlier.validUntil !== null) {
    return false;
  }
  const ep = earlier.pattern.toLowerCase();
  const lp = later.pattern.toLowerCase();
  if (earlier.operator === "glob" && ep === "*") return true;
  if (earlier.target !== later.target) return false;
  if (earlier.operator === "suffix") {
    return (later.operator === "equals" || later.operator === "suffix") && lp.endsWith(ep);
  }
  if (earlier.operator === "equals" && later.operator === "equals") {
    if (ep === lp) return earlier.matchSubdomains || !later.matchSubdomains;
    return earlier.matchSubdomains && later.target === "domain" && lp.endsWith(`.${ep}`);
  }
  return false;
}

/**
 * Reglas que no cambian ninguna decisión (se pueden quitar sin efecto). Heurística, a propósito
 * simple y conservadora (nunca marca una regla que sí decide; puede dejar sin marcar una redundante):
 *  1. `default-effect`: su efecto es el default del modo (deny en allowlist, allow en denylist) y
 *     ninguna regla POSTERIOR en el orden de evaluación tiene el efecto contrario (es lo único que
 *     podría necesitar de ella: excluir un subconjunto de lo que esa regla posterior decide).
 *  2. `shadowed`: otra regla ANTERIOR, siempre vigente, la cubre por completo (mismo target; suffix
 *     que termina igual, equals idéntico con o sin subdominios, o glob `*`), así que nunca decide.
 * Solo se analizan reglas activas; la vigencia se ignora al buscar "posteriores" (puede activarse).
 */
export function analyzeIneffective(
  mode: EmailRulesetMode,
  rules: readonly EmailRuleData[],
): IneffectiveRule[] {
  const live = rules.filter((r) => r.active).sort(compareRules);
  const defaultEffect = defaultDecision(mode);
  const out: IneffectiveRule[] = [];
  live.forEach((rule, i) => {
    const earlier = live.slice(0, i).find((e) => covers(e, rule));
    if (earlier !== undefined) {
      out.push({ ruleId: rule.id, reason: "shadowed", shadowedBy: earlier.id });
      return;
    }
    if (
      rule.effect === defaultEffect &&
      !live.slice(i + 1).some((l) => l.effect !== defaultEffect)
    ) {
      out.push({ ruleId: rule.id, reason: "default-effect" });
    }
  });
  return out;
}
