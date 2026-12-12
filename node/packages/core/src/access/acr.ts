// Niveles de garantía de autenticación (`acr`) y step-up (RFC 9470). Patrón: tabla cerrada y
// funciones puras; el `acr` nunca lo elige el cliente. Un `acr` desconocido o ausente nunca cumple.
//   urn:guardian:acr:1 un factor · :2 contraseña + segundo factor · :3 resistente a phishing
export const ACR_PREFIX = "urn:guardian:acr:";
export const ACR_SINGLE = `${ACR_PREFIX}1`;
export const ACR_MFA = `${ACR_PREFIX}2`;
export const ACR_PHISHING_RESISTANT = `${ACR_PREFIX}3`;

export const ACR_VALUES_SUPPORTED: readonly string[] = [
  ACR_SINGLE,
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
];

/** Nivel numérico de un `acr` conocido; 0 si no es uno de los nuestros. */
export function acrLevel(acr: string | undefined): number {
  if (acr === undefined) return 0;
  return ACR_VALUES_SUPPORTED.indexOf(acr) + 1;
}

/** `have` cumple `need` si su nivel es igual o mayor (un `acr` desconocido nunca cumple). */
export function satisfiesAcr(have: string | undefined, need: string): boolean {
  const required = acrLevel(need);
  return required > 0 && acrLevel(have) >= required;
}

export interface StepUpNeed {
  readonly acr?: string | undefined;
  readonly maxAge?: number | undefined;
}

export interface StepUpClaims {
  readonly acr?: string | undefined;
  /** Segundos Unix de la autenticación original. */
  readonly authTime?: number | undefined;
}

/** `ok` si el token alcanza; si no, el motivo estable (`STEP_UP_ACR` o `STEP_UP_STALE`). */
export function checkStepUp(
  claims: StepUpClaims,
  need: StepUpNeed,
  nowSeconds: number,
): "ok" | "STEP_UP_ACR" | "STEP_UP_STALE" {
  if (need.acr !== undefined && !satisfiesAcr(claims.acr, need.acr)) return "STEP_UP_ACR";
  if (
    need.maxAge !== undefined &&
    (claims.authTime === undefined || nowSeconds - claims.authTime > need.maxAge)
  ) {
    return "STEP_UP_STALE";
  }
  return "ok";
}
