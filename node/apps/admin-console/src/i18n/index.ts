// Utilidades de i18n (es/en/pt). Patrón: funciones puras — la elección de idioma y la
// interpolación no dependen de React, así se prueban sin renderizar. `en` y `pt` están tipados
// contra `Messages` (las claves de `es`): una clave faltante es un error de typecheck.
import { en } from "./en";
import { es, type MessageKey, type Messages } from "./es";
import { pt } from "./pt";

export type Lang = "es" | "en" | "pt";
export const LANGS: readonly Lang[] = ["es", "en", "pt"];
export const DEFAULT_LANG: Lang = "es";
export const DICTIONARIES: Readonly<Record<Lang, Messages>> = { es, en, pt };

/** Nombre de cada idioma en su propio idioma (para el selector). */
export const LANG_NAMES: Readonly<Record<Lang, string>> = {
  es: "Español",
  en: "English",
  pt: "Português (Brasil)",
};

/** Etiqueta BCP 47 usada por `Intl` para fechas y números. */
export const LOCALES: Readonly<Record<Lang, string>> = { es: "es", en: "en", pt: "pt-BR" };

export const isLang = (value: unknown): value is Lang =>
  typeof value === "string" && LANGS.some((l) => l === value);

const fromTag = (tag: string | null | undefined): Lang | undefined =>
  LANGS.find((l) => tag?.toLowerCase().startsWith(l) === true);

/** `?lang=` > valor guardado (validado contra `LANGS`) > idioma del navegador > español. */
export function detectLang(
  search: string,
  stored: string | null | undefined,
  navigatorLanguage: string | undefined,
): Lang {
  const asked = new URLSearchParams(search).get("lang")?.toLowerCase().slice(0, 2);
  const fromQuery = LANGS.find((l) => l === asked);
  if (fromQuery !== undefined) return fromQuery;
  if (isLang(stored)) return stored;
  return fromTag(navigatorLanguage) ?? DEFAULT_LANG;
}

export type Vars = Readonly<Record<string, string | number>>;

/** Reemplaza `{nombre}` por su valor; lo que no tiene valor queda tal cual. */
export function format(template: string, vars: Vars = {}): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) => {
    const v = vars[name];
    return v === undefined ? whole : String(v);
  });
}

export type Translate = (key: MessageKey, vars?: Vars) => string;

export function makeTranslate(lang: Lang): Translate {
  const dict = DICTIONARIES[lang];
  return (key, vars) => format(dict[key], vars);
}

/** Fecha y hora en el locale del idioma; "—" si no hay o es inválida. */
export function formatDateTime(lang: Lang, iso: string | null): string {
  if (iso === null) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(LOCALES[lang]);
}

export function formatNumber(lang: Lang, n: number): string {
  return new Intl.NumberFormat(LOCALES[lang]).format(n);
}

export type { MessageKey, Messages };
