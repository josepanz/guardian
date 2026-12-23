// Reglas `map` de una fuente de identidad: traducen atributos del usuario externo a roles y claims.
// Patrón: evaluador puro (sin base de datos) + validación con razones cerradas. Reglas de seguridad:
//  - los claims agregados salen de una ALLOWLIST de nombres (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`) y NUNCA
//    pueden ser reservados (sub, iss, aud, exp, iat, nbf, jti, scope, cnf, tenant y los del propio
//    token): un atributo externo no puede pisar lo que firma el servidor;
//  - una regla no puede asignar un rol privilegiado ni de sistema: eso sigue yendo por maker-checker;
//  - una regex inválida no coincide (fallo cerrado) y corre con RE2 (sin ReDoS);
//  - todas las reglas que coinciden se aplican (unión), en orden de prioridad.
import { CLAIM_NAME, isReservedClaim, RESERVED_CLAIMS } from "../../common/reserved-claims";
import { KEY_PATTERN, isReservedKey } from "../attributes/attribute-rules";
import { isValidRegex, MAX_PATTERN_LENGTH, valueMatches, type RuleOperator } from "./rule-matcher";

export type MapAction = "assign_role" | "add_claim" | "set_attribute";

export { RESERVED_CLAIMS, isReservedClaim, CLAIM_NAME };
export const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
export const MAX_CLAIM_VALUE = 256;
const MAX_ATTRIBUTES = 64;
const MAX_VALUES = 64;
const MAX_ATTRIBUTE_VALUE = 512;
const CONTROL = /[\u0000-\u001f\u007f]/;

export interface MapRule {
  readonly attribute: string;
  readonly operator: RuleOperator;
  readonly pattern: string;
  readonly action: MapAction;
  /** `assign_role`: id público del rol. `add_claim`: nombre del claim. */
  readonly target: string;
  readonly claimValue: string | null;
  readonly priority: number;
  readonly enabled: boolean;
}

export type MappedClaims = Readonly<Record<string, string | readonly string[]>>;

export interface MapDecision {
  /** Ids públicos de los roles a asignar. */
  readonly roleIds: readonly string[];
  /** Claims resultantes (un nombre con varios valores distintos queda como lista). */
  readonly claims: MappedClaims;
  /**
   * `set_attribute` (oleada 22): clave del atributo extensible del usuario -> valores en texto, en orden
   * de prioridad. El servicio los convierte al tipo declarado y los valida; lo que no cumple se descarta.
   */
  readonly attributes: Readonly<Record<string, readonly string[]>>;
}

/** Claim que una regla puede agregar: nombre seguro, no reservado y dentro de la allowlist. */
export function isMappableClaim(name: string, allowed: readonly string[]): boolean {
  return CLAIM_NAME.test(name) && !isReservedClaim(name) && allowed.includes(name);
}

export function isValidClaimValue(v: string): boolean {
  return v.length > 0 && v.length <= MAX_CLAIM_VALUE && !CONTROL.test(v);
}

/** Razones por las que una regla no es válida (vacío = válida). Nombres de campo, nunca valores. */
export function mapRuleProblems(
  r: Pick<MapRule, "attribute" | "operator" | "pattern" | "action" | "target" | "claimValue">,
  allowedClaims: readonly string[],
): string[] {
  const out: string[] = [];
  if (!ATTRIBUTE_NAME.test(r.attribute)) out.push("attribute");
  if (
    r.pattern.trim() === "" ||
    r.pattern.length > MAX_PATTERN_LENGTH ||
    (r.operator === "regex" && !isValidRegex(r.pattern))
  ) {
    out.push("pattern");
  }
  if (r.action === "set_attribute") {
    if (!KEY_PATTERN.test(r.target) || isReservedKey(r.target)) out.push("target.attribute");
    if (r.claimValue === null || !isValidClaimValue(r.claimValue)) out.push("claimValue");
  } else if (r.action === "add_claim") {
    if (!CLAIM_NAME.test(r.target) || isReservedClaim(r.target)) out.push("target.reserved");
    else if (!allowedClaims.includes(r.target)) out.push("target.notAllowed");
    if (r.claimValue === null || !isValidClaimValue(r.claimValue)) out.push("claimValue");
  } else {
    if (r.target.trim() === "" || r.target.length > 64) out.push("target");
    if (r.claimValue !== null) out.push("claimValue");
  }
  return out;
}

/**
 * Atributos del usuario externo a un mapa `nombre (minúsculas) -> valores`: solo cadenas, números y
 * booleanos (o listas de ellos); lo demás se descarta. Con topes de cantidad y de largo.
 */
export function normalizeAttributes(raw: unknown): Map<string, string[]> {
  const out = new Map<string, string[]>();
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return out;
  for (const [name, value] of Object.entries(raw)) {
    if (out.size >= MAX_ATTRIBUTES) break;
    if (!ATTRIBUTE_NAME.test(name)) continue;
    const list = Array.isArray(value) ? (value as unknown[]) : [value];
    const values = list
      .filter(
        (v): v is string | number | boolean =>
          typeof v === "string" || typeof v === "number" || typeof v === "boolean",
      )
      .map((v) => String(v))
      .filter((v) => v.length > 0 && v.length <= MAX_ATTRIBUTE_VALUE)
      .slice(0, MAX_VALUES);
    if (values.length > 0) out.set(name.toLowerCase(), values);
  }
  return out;
}

export function evaluateMapRules(
  rules: readonly MapRule[],
  attributes: ReadonlyMap<string, readonly string[]>,
  allowedClaims: readonly string[],
): MapDecision {
  const roleIds = new Set<string>();
  const claims = new Map<string, Set<string>>();
  const attrs = new Map<string, string[]>();
  const ordered = rules.filter((r) => r.enabled).sort((a, b) => a.priority - b.priority);
  for (const rule of ordered) {
    const values = attributes.get(rule.attribute.toLowerCase());
    if (values === undefined) continue;
    if (!values.some((v) => valueMatches(rule.operator, rule.pattern, v) === true)) continue;
    if (rule.action === "assign_role") {
      roleIds.add(rule.target);
    } else if (rule.action === "set_attribute") {
      if (
        rule.claimValue !== null &&
        KEY_PATTERN.test(rule.target) &&
        !isReservedKey(rule.target)
      ) {
        const list = attrs.get(rule.target) ?? [];
        if (!list.includes(rule.claimValue)) list.push(rule.claimValue);
        attrs.set(rule.target, list);
      }
    } else if (rule.claimValue !== null && isMappableClaim(rule.target, allowedClaims)) {
      const set = claims.get(rule.target) ?? new Set<string>();
      set.add(rule.claimValue);
      claims.set(rule.target, set);
    }
  }
  const out: Record<string, string | readonly string[]> = {};
  for (const [name, set] of claims) {
    const [only, ...rest] = set;
    out[name] = only !== undefined && rest.length === 0 ? only : [...set];
  }
  return { roleIds: [...roleIds], claims: out, attributes: Object.fromEntries(attrs) };
}

/** Claims guardados de un usuario, revalidados contra la allowlist ACTUAL al emitir un token. */
export function emittableClaims(stored: unknown, allowed: readonly string[]): MappedClaims {
  if (typeof stored !== "object" || stored === null || Array.isArray(stored)) return {};
  const out: Record<string, string | readonly string[]> = {};
  for (const [name, value] of Object.entries(stored)) {
    if (!isMappableClaim(name, allowed)) continue;
    if (typeof value === "string" && isValidClaimValue(value)) out[name] = value;
    else if (Array.isArray(value)) {
      const list = (value as unknown[]).filter(
        (v): v is string => typeof v === "string" && isValidClaimValue(v),
      );
      if (list.length > 0) out[name] = list.slice(0, 20);
    }
  }
  return out;
}
