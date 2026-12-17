// Normalización de una dirección de email para las reglas de email (oleada 15a). Patrón: función
// pura y total — devuelve `undefined` si la dirección es inválida (el evaluador responde `malformed`).
// Reglas: se recorta el borde; exactamente un `@`; parte local de 1 a 64 octetos UTF-8, sin
// espacios ni controles, y NUNCA se modifica (distinguir mayúsculas es decisión del servidor de
// correo, no nuestra); el dominio se pasa a minúsculas, sin punto final, IDN -> punycode
// (`url.domainToASCII`) y debe ser un hostname válido de al menos dos etiquetas; total <= 254.
import { domainToASCII } from "node:url";

export const MAX_EMAIL_LENGTH = 254;
export const MAX_LOCAL_LENGTH = 64;
/** Tope del texto crudo que se procesa (antes de normalizar): defensa contra entradas gigantes. */
export const MAX_RAW_EMAIL_LENGTH = 512;

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const FORBIDDEN_LOCAL = new RegExp(
  "[\\x00-\\x20\\x7f-\\x9f" + String.fromCharCode(0x2028, 0x2029) + "]",
);

export interface NormalizedEmail {
  readonly local: string;
  readonly domain: string;
  /** `local@domain` con el dominio normalizado. */
  readonly email: string;
}

/** `true` si `host` (ya en minúsculas y ASCII) es un hostname de dos o más etiquetas. */
export function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  const labels = host.split(".");
  return labels.length >= 2 && labels.every((l) => LABEL.test(l));
}

/** Dominio a minúsculas, sin punto final y en punycode; `undefined` si no es un hostname válido. */
export function normalizeDomain(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_RAW_EMAIL_LENGTH) return undefined;
  const withoutDot = trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
  if (withoutDot.length === 0 || withoutDot.startsWith(".") || withoutDot.includes("..")) {
    return undefined;
  }
  const ascii = domainToASCII(withoutDot).toLowerCase();
  return isValidHostname(ascii) ? ascii : undefined;
}

export function normalizeEmail(raw: string): NormalizedEmail | undefined {
  if (raw.length > MAX_RAW_EMAIL_LENGTH) return undefined;
  const value = raw.trim();
  const at = value.indexOf("@");
  if (at < 1 || at !== value.lastIndexOf("@")) return undefined;
  const local = value.slice(0, at);
  if (Buffer.byteLength(local, "utf8") > MAX_LOCAL_LENGTH || FORBIDDEN_LOCAL.test(local)) {
    return undefined;
  }
  const domain = normalizeDomain(value.slice(at + 1));
  if (domain === undefined) return undefined;
  const email = `${local}@${domain}`;
  if (Buffer.byteLength(email, "utf8") > MAX_EMAIL_LENGTH) return undefined;
  return { local, domain, email };
}

/**
 * Forma canónica (oleada 16a): la parte local sin `+etiqueta` (todo desde el primer `+`) y el dominio
 * ya normalizado. NO toca los puntos (en el servidor de correo pueden ser significativos). Si quitar
 * la etiqueta dejara la parte local vacía (`+x@dominio`), se conserva la original.
 */
export function canonicalEmail(email: NormalizedEmail): NormalizedEmail {
  const plus = email.local.indexOf("+");
  if (plus < 1) return email;
  const local = email.local.slice(0, plus);
  return { local, domain: email.domain, email: `${local}@${email.domain}` };
}

/** `true` si la parte local lleva una etiqueta `+` (alias). */
export const hasAlias = (email: NormalizedEmail): boolean => email.local.includes("+");
