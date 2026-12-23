// Utilidades de i18n (es/en/pt). Patrón: funciones puras — la elección de idioma y la interpolación
// no dependen de React, así se prueban sin renderizar.
import { en } from "./en";
import { pt } from "./pt";
import { es, type MessageKey, type Messages } from "./es";

/** Idiomas soportados. Agregar uno: sumarlo acá y su diccionario en `DICTIONARIES` (tipado). */
export const LANGS = ["es", "en", "pt"] as const;
export type Lang = (typeof LANGS)[number];
export const DEFAULT_LANG: Lang = "es";
export const DICTIONARIES: Readonly<Record<Lang, Messages>> = { es, en, pt };

/**
 * Prioridad: `?lang=` (que el servidor completa con `ui_locales` de OIDC) > preferencia guardada >
 * idioma del navegador > español.
 */
export function detectLang(
  search: string,
  navigatorLanguage: string | undefined,
  stored?: Lang,
): Lang {
  const asked = new URLSearchParams(search).get("lang")?.toLowerCase().slice(0, 2);
  const fromQuery = LANGS.find((l) => l === asked);
  if (fromQuery !== undefined) return fromQuery;
  if (stored !== undefined) return stored;
  const fromBrowser = LANGS.find((l) => navigatorLanguage?.toLowerCase().startsWith(l) === true);
  return fromBrowser ?? DEFAULT_LANG;
}

/** Reemplaza `{nombre}` por su valor; lo que no tiene valor queda tal cual. */
export function format(template: string, vars: Readonly<Record<string, string>> = {}): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) => vars[name] ?? whole);
}

export type Translate = (key: MessageKey, vars?: Readonly<Record<string, string>>) => string;

/** Textos propios del tenant (branding): solo reemplazan las claves conocidas. */
export const BRANDING_TEXT_KEYS: Readonly<Record<string, MessageKey>> = {
  loginTitle: "login.title",
  loginSubtitle: "login.subtitle",
  consentTitle: "consent.title",
  footer: "footer.default",
};

export function makeTranslate(
  lang: Lang,
  overrides: Readonly<Partial<Record<MessageKey, string>>>,
): Translate {
  const dict = DICTIONARIES[lang];
  return (key, vars) => format(overrides[key] ?? dict[key], vars);
}

export type { MessageKey, Messages };
