// Resolución de scope y audiencia contra lo registrado en el cliente. Patrón: funciones puras —
// nada se concede por defecto más allá de lo que el cliente declaró (mínimo privilegio).
import type { Client } from "@prisma/client";
import { OAuthError } from "../../common/oauth/oauth-error";
import { MAX_REPEATED_VALUES, isSubset, parseScopes, type OAuthParams } from "./params";

/** Scope pedido (o el por defecto) acotado a `allowed`; fuera de lo permitido es `invalid_scope`. */
export function resolveScope(
  requested: string | undefined,
  allowed: readonly string[],
  defaults: readonly string[] = allowed,
): string {
  const list = requested === undefined ? [...defaults] : parseScopes(requested);
  if (list.length === 0 || !isSubset(list, allowed)) {
    throw new OAuthError("invalid_scope", { reason: "SCOPE_NOT_ALLOWED" });
  }
  return list.join(" ");
}

/**
 * Audiencia pedida con `resource` (RFC 8707) o `audience` (RFC 8693). Debe estar registrada en el
 * cliente; sin pedido se usan las del cliente. Una audiencia ajena es `invalid_target`.
 */
export function resolveAudience(client: Client, params: OAuthParams): string[] {
  const requested = params.get("resource") ?? params.get("audience");
  if (requested === undefined) {
    if (client.audiences.length === 0) {
      throw new OAuthError("invalid_target", { reason: "CLIENT_WITHOUT_AUDIENCE" });
    }
    return [...client.audiences];
  }
  if (!client.audiences.includes(requested)) {
    throw new OAuthError("invalid_target", { reason: "AUDIENCE_NOT_REGISTERED" });
  }
  return [requested];
}

/**
 * Token-exchange (RFC 8693 §2.1): `audience` y `resource` pueden repetirse. Los destinos son la unión
 * de ambos, sin duplicados (un valor repetido, también entre los dos parámetros, es `invalid_request`)
 * y como mucho `MAX_REPEATED_VALUES` en total. Todo o nada: si UNO no está registrado en el cliente,
 * se rechaza el pedido entero con `invalid_target`. Sin pedido se usan las del cliente.
 */
export function resolveAudiences(client: Client, params: OAuthParams): string[] {
  const requested = [...params.getAll("resource"), ...params.getAll("audience")];
  if (requested.length === 0) return resolveAudience(client, params);
  if (requested.length > MAX_REPEATED_VALUES) {
    throw new OAuthError("invalid_request", { reason: "TOO_MANY_TARGETS" });
  }
  if (new Set(requested).size !== requested.length) {
    throw new OAuthError("invalid_request", { reason: "DUPLICATE_TARGET" });
  }
  if (!requested.every((a) => client.audiences.includes(a))) {
    throw new OAuthError("invalid_target", { reason: "AUDIENCE_NOT_REGISTERED" });
  }
  return requested;
}
