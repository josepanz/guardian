// Nombre para mostrar: texto plano de 1 a 100 caracteres (puntos de código) con letras, marcas,
// números y los signos habituales en nombres. Sin controles, sin `<` `>` ni otros símbolos: el nombre
// se muestra como texto en todas las UIs, pero se rechaza lo que no tiene sentido en un nombre.
export const DISPLAY_NAME_MAX = 100;
export const DISPLAY_NAME_PATTERN = /^[\p{L}\p{M}\p{N}][\p{L}\p{M}\p{N} .,'’_-]*$/u;

/** Normaliza (NFC, recorta y colapsa espacios) y valida; `undefined` si no es un nombre válido. */
export function normalizeDisplayName(raw: string): string | undefined {
  if (/\p{C}/u.test(raw)) return undefined; // controles, saltos de línea, formato invisible
  const name = raw.normalize("NFC").trim().replace(/\s+/gu, " ");
  if (name === "" || Array.from(name).length > DISPLAY_NAME_MAX) return undefined;
  return DISPLAY_NAME_PATTERN.test(name) ? name : undefined;
}
