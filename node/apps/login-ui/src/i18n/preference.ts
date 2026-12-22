// Preferencia de idioma del navegador. Único uso permitido de `localStorage` en login-ui (ver
// static-guards.test.ts): una clave acotada con el código de idioma, validada contra `LANGS` al
// leer y al escribir. Nunca guarda tokens, datos de usuario ni nada que no sea `es`/`en`/`pt`.
import { LANGS, type Lang } from "./index";

export const LANG_STORAGE_KEY = "guardian.lang";

export function isLang(value: unknown): value is Lang {
  return typeof value === "string" && (LANGS as readonly string[]).includes(value);
}

/** Idioma guardado, o `undefined` si no hay, es inválido o el almacenamiento no está disponible. */
export function readStoredLang(): Lang | undefined {
  try {
    const value = window.localStorage.getItem(LANG_STORAGE_KEY);
    return isLang(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Guarda la preferencia; si el navegador bloquea el almacenamiento, sigue sin persistir. */
export function storeLang(lang: Lang): void {
  try {
    window.localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // Almacenamiento bloqueado (modo privado, política): el idioma rige solo para esta visita.
  }
}
