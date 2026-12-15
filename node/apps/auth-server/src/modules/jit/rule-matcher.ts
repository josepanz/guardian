// Rulesets de aprovisionamiento JIT (allow/deny por email o dominio). Patrón: evaluador puro de
// reglas ordenadas — primera coincidencia gana (prioridad ascendente; a igual prioridad `deny`
// antes que `allow`); sin coincidencia rige el efecto por defecto de la fuente (`deny`).
// Operadores: equals | suffix | glob | regex. Las regex corren con RE2 (tiempo lineal, sin
// retroceso: anti-ReDoS) y deben calzar el valor COMPLETO. La comparación es insensible a
// mayúsculas. Fallo cerrado: una regla inválida que no compila no habilita nada (allow = no
// coincide) y una `deny` inválida bloquea.
import { RE2 } from "re2-wasm";

export type RuleEffect = "allow" | "deny";
export type RuleField = "email" | "domain";
export type RuleOperator = "equals" | "suffix" | "glob" | "regex";

export interface JitRule {
  readonly effect: RuleEffect;
  readonly field: RuleField;
  readonly operator: RuleOperator;
  readonly pattern: string;
  readonly priority: number;
  readonly enabled: boolean;
}

export const MAX_PATTERN_LENGTH = 256;
export const MAX_VALUE_LENGTH = 320;

const regexCache = new Map<string, RE2 | null>();
const REGEX_CACHE_LIMIT = 256;

function compile(pattern: string, ignoreCase = false): RE2 | null {
  const key = ignoreCase ? `i:${pattern}` : `s:${pattern}`;
  const cached = regexCache.get(key);
  if (cached !== undefined) return cached;
  let compiled: RE2 | null;
  try {
    compiled = new RE2(`^(?:${pattern})$`, ignoreCase ? "iu" : "u");
  } catch {
    compiled = null;
  }
  if (regexCache.size >= REGEX_CACHE_LIMIT) regexCache.clear();
  regexCache.set(key, compiled);
  return compiled;
}

/**
 * Regex RE2 sobre el valor COMPLETO (módulo compartido con las reglas de email). `undefined` si no
 * compila: el llamador decide el fallo (siempre cerrado).
 */
export function regexMatches(
  pattern: string,
  value: string,
  ignoreCase = false,
): boolean | undefined {
  if (pattern.length > MAX_PATTERN_LENGTH) return undefined;
  const re = compile(pattern, ignoreCase);
  return re === null ? undefined : re.test(value);
}

/** `true` si la regex es válida para RE2 (sin retrocesos, lookaround ni backreferences). */
export function isValidRegex(pattern: string): boolean {
  return pattern.length > 0 && pattern.length <= MAX_PATTERN_LENGTH && compile(pattern) !== null;
}

/** Glob con `*` (cualquier secuencia) y `?` (un carácter); algoritmo iterativo, sin regex. */
export function globMatch(pattern: string, value: string): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let mark = 0;
  while (v < value.length) {
    const pc = pattern[p];
    if (pc === "*") {
      star = p;
      mark = v;
      p += 1;
    } else if (pc === "?" || (pc !== undefined && pc === value[v])) {
      p += 1;
      v += 1;
    } else if (star >= 0) {
      p = star + 1;
      mark += 1;
      v = mark;
    } else {
      return false;
    }
  }
  while (pattern[p] === "*") p += 1;
  return p === pattern.length;
}

/**
 * Coincidencia de un valor cualquiera (atributo de la fuente) con `operator`/`pattern`. `equals`,
 * `suffix` y `glob` no distinguen mayúsculas; la regex (RE2, valor completo) se evalúa tal cual (para
 * ignorar mayúsculas, `(?i)`). `undefined` si la regex no compila (el llamador falla cerrado).
 */
export function valueMatches(
  operator: RuleOperator,
  pattern: string,
  value: string,
): boolean | undefined {
  if (value.length > MAX_VALUE_LENGTH * 2 || pattern.length > MAX_PATTERN_LENGTH) return false;
  switch (operator) {
    case "equals":
      return value.toLowerCase() === pattern.toLowerCase();
    case "suffix":
      return value.toLowerCase().endsWith(pattern.toLowerCase());
    case "glob":
      return globMatch(pattern.toLowerCase(), value.toLowerCase());
    case "regex": {
      const re = compile(pattern);
      return re === null ? undefined : re.test(value);
    }
  }
}

/** `true`/`false` si la regla coincide; `undefined` si es una regex inválida (no compila). */
export function ruleMatches(rule: JitRule, email: string): boolean | undefined {
  const normalized = email.trim().toLowerCase();
  if (normalized.length > MAX_VALUE_LENGTH) return false;
  const value =
    rule.field === "email" ? normalized : normalized.slice(normalized.lastIndexOf("@") + 1);
  const pattern = rule.pattern.toLowerCase();
  switch (rule.operator) {
    case "equals":
      return value === pattern;
    case "suffix":
      return value.endsWith(pattern);
    case "glob":
      return pattern.length <= MAX_PATTERN_LENGTH && globMatch(pattern, value);
    case "regex": {
      const re = rule.pattern.length <= MAX_PATTERN_LENGTH ? compile(rule.pattern) : null;
      return re === null ? undefined : re.test(rule.field === "email" ? normalized : value);
    }
  }
}

export interface RuleDecision {
  readonly effect: RuleEffect;
  /** `true` si lo decidió una regla; `false` si rigió el efecto por defecto. */
  readonly matched: boolean;
}

export function evaluateRules(
  rules: readonly JitRule[],
  email: string,
  defaultEffect: RuleEffect = "deny",
): RuleDecision {
  const ordered = rules
    .filter((r) => r.enabled)
    .sort(
      (a, b) =>
        a.priority - b.priority || (a.effect === b.effect ? 0 : a.effect === "deny" ? -1 : 1),
    );
  for (const rule of ordered) {
    const hit = ruleMatches(rule, email);
    if (hit === true) return { effect: rule.effect, matched: true };
    if (hit === undefined && rule.effect === "deny") return { effect: "deny", matched: true };
  }
  return { effect: defaultEffect, matched: false };
}
