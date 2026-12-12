// PrincipalResolver para tokens: arma el `Principal` desde los claims ya verificados. Patrón:
// adapter de claims. `scope` (RFC 9068) -> scopes; `permissions` (nombre configurable) -> permisos;
// `sub == client_id` -> identidad de máquina.
import { AuthenticationError } from "./errors.js";
import { isRecord } from "./http.js";
import type { Principal, PrincipalResolver } from "./pipeline.js";

const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const strList = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

export interface ClaimsPrincipalOptions {
  /** Claim con los permisos `recurso:acción` (default `permissions`). */
  readonly permissionsClaim?: string;
}

export function principalFromClaims(
  credentialType: string,
  claims: Readonly<Record<string, unknown>>,
  o: ClaimsPrincipalOptions = {},
): Principal {
  const sub = str(claims.sub);
  if (sub === undefined) throw new Error("MISSING_SUBJECT");
  const clientId = str(claims.client_id);
  const authTime = typeof claims.auth_time === "number" ? claims.auth_time : undefined;
  return {
    kind: clientId !== undefined && clientId === sub ? "client" : "user",
    credentialType,
    subject: sub,
    tenant: str(claims.tid),
    clientId,
    scopes: (str(claims.scope) ?? "").split(" ").filter((s) => s !== ""),
    permissions: strList(claims[o.permissionsClaim ?? "permissions"]),
    acr: str(claims.acr),
    amr: Array.isArray(claims.amr) ? strList(claims.amr) : undefined,
    authTime,
    kid: undefined,
    claims,
  };
}

export function claimsResolver(
  o: ClaimsPrincipalOptions = {},
): PrincipalResolver<Readonly<Record<string, unknown>>> {
  return { resolve: (claims, type) => principalFromClaims(type, claims, o) };
}

/** Rechaza tokens ligados a DPoP/mTLS (`cnf`): este adapter no valida la prueba de posesión. */
export function assertUnbound(claims: Readonly<Record<string, unknown>>): void {
  if (isRecord(claims.cnf)) throw new AuthenticationError("TOKEN_BOUND_UNSUPPORTED");
}
