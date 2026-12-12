// Política de MFA para el login federado (`oidc_federation`). Patrón: función pura sobre el `amr`
// del IdP — decide si el segundo factor lo hizo el IdP (y se confía) o si guardian lo exige de
// forma local según la política MFA del tenant. Default seguro: `require_local_mfa`; solo con
// `trust_idp_amr` Y un `amr` del IdP que traiga `mfa`, `hwk` u `otp` se omite el factor local. Del
// `amr` del IdP solo se copian valores de una lista cerrada (nunca texto libre, y nunca `pwd`).
export type FederatedMfaPolicy = "trust_idp_amr" | "require_local_mfa";

export const DEFAULT_FEDERATED_MFA_POLICY: FederatedMfaPolicy = "require_local_mfa";

/** `amr` del IdP (RFC 8176) que prueban un segundo factor. */
const STRONG = new Set(["mfa", "hwk", "otp"]);
/** Valores que se aceptan copiar a la sesión cuando se confía en el IdP. */
const COPYABLE = new Set(["mfa", "hwk", "otp", "sms", "swk", "pop"]);

export type FederatedMfaDecision =
  | { readonly trusted: true; readonly amr: readonly string[] }
  | { readonly trusted: false; readonly amr: readonly string[] };

export function decideFederatedMfa(policy: string, idpAmr: unknown): FederatedMfaDecision {
  const claimed = Array.isArray(idpAmr)
    ? (idpAmr as unknown[]).filter((v): v is string => typeof v === "string")
    : [];
  if (policy !== "trust_idp_amr" || !claimed.some((a) => STRONG.has(a))) {
    return { trusted: false, amr: ["fed"] };
  }
  const copied = claimed.filter((a) => COPYABLE.has(a));
  return { trusted: true, amr: [...new Set(["fed", ...copied, "mfa"])] };
}
