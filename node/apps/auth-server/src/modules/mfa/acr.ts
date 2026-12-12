// Niveles de garantía de autenticación (`acr`) y métodos (`amr`, RFC 8176). Patrón: funciones puras
// y tabla cerrada — el `acr` NUNCA lo elige el cliente: se deriva de los `amr` realmente cumplidos.
//   urn:guardian:acr:1  un factor (contraseña, federación)
//   urn:guardian:acr:2  contraseña + segundo factor (TOTP, OTP, recuperación si la política lo cuenta)
//   urn:guardian:acr:3  contraseña + clave WebAuthn con verificación de usuario (resistente a phishing)
// `amr`: `pwd`, `otp` (TOTP y OTP por email), `sms`, `hwk` (WebAuthn), `rec` (código de recuperación,
// valor propio no registrado en RFC 8176) y `mfa` (agregado cuando el segundo factor cuenta).
export {
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
  ACR_PREFIX,
  ACR_SINGLE,
  ACR_VALUES_SUPPORTED,
  acrLevel,
  satisfiesAcr,
} from "@josepanz/guardian-core";
import { ACR_MFA, ACR_PHISHING_RESISTANT, ACR_SINGLE, acrLevel } from "@josepanz/guardian-core";

export function acrFromAmr(amr: readonly string[]): string {
  if (amr.includes("mfa") && amr.includes("hwk")) return ACR_PHISHING_RESISTANT;
  if (amr.includes("mfa")) return ACR_MFA;
  return ACR_SINGLE;
}

/** Nivel mínimo pedido por `acr_values` (el menor de los reconocidos); 0 si no pide ninguno. */
export function requestedAcrLevel(values: readonly string[]): number {
  const levels = values.map(acrLevel).filter((l) => l > 0);
  return levels.length === 0 ? 0 : Math.min(...levels);
}

/** `acr_values` de la request: lista separada por espacios, acotada. */
export function parseAcrValues(raw: string | undefined | null): string[] {
  if (raw === undefined || raw === null) return [];
  return raw
    .split(/\s+/)
    .filter((v) => v !== "" && v.length <= 128)
    .slice(0, 10);
}

/** `acr` de una sesión: el guardado o, en sesiones anteriores a la columna, el derivado de `amr`. */
export function sessionAcr(session: {
  readonly acr: string | null;
  readonly amr: readonly string[];
}): string {
  return session.acr ?? acrFromAmr(session.amr);
}
