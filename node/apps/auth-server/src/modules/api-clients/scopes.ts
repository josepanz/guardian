// Scopes de API Client (`dominio:acción`, comodín `dominio:*`, hasta 50) y allowlist de IP (CIDR,
// hasta 50). Patrón: funciones puras. La coincidencia reutiliza la de permisos de administración:
// `portal:*` cubre `portal:read`, nunca otro dominio ni el comodín total.
import { ipInAnyCidr, isValidCidr } from "../../common/net/cidr";
import { isValidPermissionKey, permissionMatches } from "../authz/permission-matcher";

export const MAX_SCOPES = 50;
export const MAX_ALLOWED_IPS = 50;

/** `true` si `granted` (lista de scopes concedidos) cubre `required`. */
export function scopeCovers(granted: readonly string[], required: string): boolean {
  return granted.some((g) => permissionMatches(g, required));
}

/** Todos los scopes de `inner` están cubiertos por `ceiling` (un comodín interno exige el mismo comodín). */
export function scopesWithin(inner: readonly string[], ceiling: readonly string[]): boolean {
  return inner.every((s) => scopeCovers(ceiling, s));
}

/** Códigos de rechazo de una lista de scopes (vacía si es válida). */
export function scopeProblems(scopes: readonly string[]): string[] {
  const problems: string[] = [];
  if (scopes.length > MAX_SCOPES) problems.push("TOO_MANY_SCOPES");
  if (!scopes.every(isValidPermissionKey)) problems.push("BAD_SCOPE");
  if (new Set(scopes).size !== scopes.length) problems.push("DUPLICATE_SCOPE");
  return problems;
}

/** Códigos de rechazo de una lista de CIDR/IP (vacía si es válida). */
export function ipProblems(ips: readonly string[]): string[] {
  const problems: string[] = [];
  if (ips.length > MAX_ALLOWED_IPS) problems.push("TOO_MANY_IPS");
  if (!ips.every(isValidCidr)) problems.push("BAD_CIDR");
  return problems;
}

/** Sin lista no hay restricción; con lista, la IP real debe caer en algún rango. */
export function ipAllowed(ip: string | undefined, allowedIps: readonly string[]): boolean {
  return allowedIps.length === 0 || ipInAnyCidr(ip, allowedIps);
}
