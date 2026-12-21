// Binding del `state` de federación al navegador que inició el flujo (RFC 6749 §10.12: login CSRF).
// Patrón: cookie por transacción — `start` fija `__Secure-gd_fed_<id>=<binding>` (256 bits CSPRNG) en el
// navegador que viaja al IdP y la transacción guarda solo el HMAC del binding dentro del secreto
// cifrado; `complete` exige que la cookie llegue y coincida antes de canjear el código. Sin esto, un
// atacante podría hacer que la víctima abra un callback con el `code`/`state` de la cuenta del atacante.
// Atributos: `HttpOnly; Secure; SameSite=None; Path=/v1/federation/callback`. `SameSite=None` es
// necesario para el `form_post` cross-site de Apple (un POST desde appleid.apple.com no lleva cookies
// Lax); el `Path` acotado y el nombre por transacción (sufijo del hash del `state`) evitan que otras
// peticiones la reciban y permiten varias pestañas en paralelo.
import { timingSafeEqual } from "node:crypto";

export const FEDERATION_COOKIE_PREFIX = "__Secure-gd_fed_";
export const FEDERATION_COOKIE_PATH = "/v1/federation/callback";
const SUFFIX_LENGTH = 12;

/** Nombre de la cookie de una transacción (sufijo: inicio del hash guardado del `state`). */
export function bindingCookieName(stateHash: string): string {
  return `${FEDERATION_COOKIE_PREFIX}${stateHash.slice(0, SUFFIX_LENGTH)}`;
}

/** `Set-Cookie` completo; con `maxAge` 0 y valor vacío borra la cookie. */
export function serializeBindingCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=${FEDERATION_COOKIE_PATH}; Max-Age=${String(maxAge)}; Secure; HttpOnly; SameSite=None`;
}

/** Comparación en tiempo constante del hash esperado contra los hashes posibles del valor presentado. */
export function bindingMatches(expected: string, candidates: readonly string[]): boolean {
  const a = Buffer.from(expected, "utf8");
  let ok = false;
  for (const c of candidates) {
    const b = Buffer.from(c, "utf8");
    if (a.length === b.length && timingSafeEqual(a, b)) ok = true;
  }
  return ok;
}
