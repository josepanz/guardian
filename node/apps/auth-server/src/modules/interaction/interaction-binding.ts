// Binding de la interacción OAuth al navegador que la inició (oleada 20d). Cierra el login CSRF y el
// robo de `interaction_id` para TODOS los métodos de login (contraseña, MFA, passkey, federación,
// términos, consentimiento, device, BFF): quien crea la interacción en `/oauth2/authorize` recibe una
// cookie `__Secure-gd_ix_<id corto>` con un valor aleatorio de 256 bits; la fila guarda solo su HMAC y
// cada paso de la interacción exige la cookie. Sin ella (o con otra), el paso falla como una
// interacción expirada. Es `HttpOnly; Secure; SameSite=Lax; Path=/`: `Lax` porque el último paso
// (`/oauth2/authorize/resume`) y el inicio de federación son navegaciones top-level; `Path=/` porque
// cubre `/v1/interactions`, `/v1/federation/start` y `/oauth2/authorize/resume` (no hay un prefijo
// común menor). El nombre lleva un sufijo estable del id (SHA-256), no depende de la versión de la
// master key y permite varias interacciones en paralelo. Las interacciones `native` quedan exentas.
import { timingSafeEqual } from "node:crypto";
import { sha256B64u } from "@josepanz/guardian-core";

export const INTERACTION_COOKIE_PREFIX = "__Secure-gd_ix_";
const SUFFIX_LENGTH = 12;

/** Nombre de la cookie de una interacción (sufijo: inicio del SHA-256 del id opaco, que es secreto). */
export function interactionCookieName(rawId: string): string {
  return `${INTERACTION_COOKIE_PREFIX}${sha256B64u(rawId).slice(0, SUFFIX_LENGTH)}`;
}

/** `Set-Cookie` completo; con `maxAge` 0 y valor vacío borra la cookie. */
export function serializeInteractionCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; Max-Age=${String(maxAge)}; Secure; HttpOnly; SameSite=Lax`;
}

/** `Set-Cookie` que borra la cookie de la interacción (al completarla). */
export const clearInteractionCookie = (rawId: string): string =>
  serializeInteractionCookie(interactionCookieName(rawId), "", 0);

/** Comparación en tiempo constante del hash guardado contra los hashes posibles del valor presentado. */
export function interactionBindingMatches(
  expected: string | null,
  candidates: readonly string[],
): boolean {
  if (expected === null) return false;
  const a = Buffer.from(expected, "utf8");
  let ok = false;
  for (const c of candidates) {
    const b = Buffer.from(c, "utf8");
    if (a.length === b.length && timingSafeEqual(a, b)) ok = true;
  }
  return ok;
}
