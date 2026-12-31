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

// ------------------------------------------------------------------ atributos extensibles (oleada 22)

/** Claim con los atributos extensibles del usuario que guardian emite en el access token. */
export const ATTRIBUTES_CLAIM = "ext";

export type AttributeValue = string | number | boolean | readonly string[];

/** Atributos del integrador leídos del token: solo valores planos o listas de textos, sin prototipo. */
export type PrincipalAttributes = Readonly<Record<string, AttributeValue>>;

const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const MAX_ATTRIBUTE_TEXT = 1000;
const MAX_ATTRIBUTE_ITEMS = 50;

function plainValue(v: unknown): AttributeValue | undefined {
  if (typeof v === "string") return v.length <= MAX_ATTRIBUTE_TEXT ? v : undefined;
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "boolean") return v;
  if (
    Array.isArray(v) &&
    v.length <= MAX_ATTRIBUTE_ITEMS &&
    v.every((x) => typeof x === "string" && x.length <= MAX_ATTRIBUTE_TEXT)
  ) {
    return [...(v as string[])];
  }
  return undefined;
}

/**
 * Atributos extensibles que guardian emite bajo `ext` (solo si el cliente pidió el scope del campo). Lee
 * con cautela: ignora lo que no sea un valor plano o una lista de textos y los nombres no válidos, y
 * devuelve un objeto SIN prototipo (un atributo llamado `constructor` o `__proto__` no pisa nada). Un
 * token sin `ext` da un objeto vacío. El valor lo firmó guardian: aun así, tipalo y validalo al usarlo.
 */
export function principalAttributes(principal: {
  readonly claims: Readonly<Record<string, unknown>>;
}): PrincipalAttributes {
  const raw = principal.claims[ATTRIBUTES_CLAIM];
  const out = Object.create(null) as Record<string, AttributeValue>;
  if (!isRecord(raw)) return out;
  for (const name of Object.keys(raw)) {
    if (!ATTRIBUTE_NAME.test(name)) continue;
    const value = plainValue(raw[name]);
    if (value !== undefined) out[name] = value;
  }
  return out;
}

/** Lector tipado: el atributo solo si es del tipo pedido (si no, `undefined`). */
export const attributeAs = {
  string: (a: PrincipalAttributes, name: string): string | undefined => {
    const v = a[name];
    return typeof v === "string" ? v : undefined;
  },
  number: (a: PrincipalAttributes, name: string): number | undefined => {
    const v = a[name];
    return typeof v === "number" ? v : undefined;
  },
  boolean: (a: PrincipalAttributes, name: string): boolean | undefined => {
    const v = a[name];
    return typeof v === "boolean" ? v : undefined;
  },
  list: (a: PrincipalAttributes, name: string): readonly string[] | undefined => {
    const v = a[name];
    return Array.isArray(v) ? (v as readonly string[]) : undefined;
  },
} as const;

// ------------------------------------------------------------------ atestación de app

/** Plataforma y veredicto de un token del grant `urn:guardian:grant-type:app-attestation`. */
export interface PrincipalAttestation {
  readonly platform: "android" | "ios";
  /** `fail` solo lo emite un cliente en `shadow`: ese token NO prueba nada. */
  readonly verdict: "pass" | "fail";
}

/**
 * Claims `att` y `att_verdict` tipados; `undefined` si el token no es de atestación (sin `attest` en
 * `amr`) o los claims no tienen un valor conocido. Para confiar, exigí `verdict === "pass"`.
 */
export function principalAttestation(principal: {
  readonly claims: Readonly<Record<string, unknown>>;
}): PrincipalAttestation | undefined {
  const { amr, att, att_verdict: verdict } = principal.claims;
  if (!strList(amr).includes("attest")) return undefined;
  if (att !== "android" && att !== "ios") return undefined;
  if (verdict !== "pass" && verdict !== "fail") return undefined;
  return { platform: att, verdict };
}
