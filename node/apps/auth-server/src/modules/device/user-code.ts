// `user_code` del device grant (RFC 8628 §6.1). Patrón: funciones puras. Alfabeto de 20 consonantes
// sin vocales (no forman palabras ofensivas), sin dígitos ni letras confundibles con ellos (0/O, 1/I,
// 5/S, 2/Z...): se lee y se dicta sin ambigüedad. 8 caracteres = 20^8 ≈ 2,6 x 10^10 (≈ 34,6 bits);
// la protección contra fuerza bruta es el límite de intentos por IP, la vida corta (15 min) y que
// cada código se pueda ingresar UNA sola vez. Se muestra como `WDJB-MJHT` y se normaliza al ingresar.
import { randomInt } from "node:crypto";

export const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";
export const USER_CODE_LENGTH = 8;

/** Código nuevo, uniforme sobre el alfabeto (`randomInt` usa el CSPRNG sin sesgo de módulo). */
export function generateUserCode(): string {
  const chars: string[] = [];
  for (let i = 0; i < USER_CODE_LENGTH; i++) {
    chars.push(USER_CODE_ALPHABET.charAt(randomInt(USER_CODE_ALPHABET.length)));
  }
  return chars.join("");
}

/** `WDJBMJHT` -> `WDJB-MJHT`. */
export function formatUserCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/**
 * Normaliza lo que tipeó la persona: mayúsculas y sin espacios, guiones ni guiones bajos. Devuelve
 * `undefined` si no es un código válido (largo o caracteres fuera del alfabeto): ni se consulta la base.
 */
export function normalizeUserCode(raw: string): string | undefined {
  const code = raw.toUpperCase().replace(/[\s_-]/g, "");
  if (code.length !== USER_CODE_LENGTH) return undefined;
  for (const ch of code) if (!USER_CODE_ALPHABET.includes(ch)) return undefined;
  return code;
}
