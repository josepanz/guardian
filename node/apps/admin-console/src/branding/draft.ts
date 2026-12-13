// Borrador del editor de branding. Patrón: modelo de formulario + conversión pura — el editor
// trabaja con strings (lo que escribe la persona) y `draftToDoc` arma el documento que viaja al PUT,
// omitiendo lo vacío; `docToDraft` lee lo que devuelve la API. La validación autoritativa es la del
// servidor (422 con razones cerradas); acá solo se avisa el contraste para que no haya sorpresas.
import { makeTranslate, type Translate } from "../i18n";
import { isRecord } from "../api/parse";

export const PALETTE_KEYS = [
  "primary",
  "accent",
  "bg",
  "surface",
  "text",
  "muted",
  "danger",
] as const;
export type PaletteKey = (typeof PALETTE_KEYS)[number];
export type PaletteDraft = Readonly<Record<PaletteKey, string>>;

export const LANGS = ["es", "en", "pt"] as const;
export const TEXT_KEYS = ["loginTitle", "loginSubtitle", "consentTitle", "footer"] as const;
export const NOTIFICATION_KEYS = [
  "emailSubject",
  "emailHeader",
  "emailFooter",
  "smsPrefix",
] as const;

export type TextsDraft = Readonly<Record<string, Readonly<Record<string, string>>>>;

export interface TokensDraft {
  readonly logoUrl: string;
  readonly radius: string;
  readonly spacing: string;
  readonly shadow: string;
  readonly buttonStyle: string;
  readonly logoPosition: string;
  readonly light: PaletteDraft | undefined;
  readonly dark: PaletteDraft | undefined;
  readonly texts: TextsDraft;
}

export interface BrandingDraft extends TokensDraft {
  readonly faviconUrl: string;
  readonly colorScheme: string;
  readonly fontFamily: string;
  readonly fontCssUrl: string;
  readonly screens: Readonly<Record<string, TokensDraft>>;
  readonly notificationTexts: TextsDraft;
}

export const DEFAULT_LIGHT: PaletteDraft = {
  primary: "#1d4ed8",
  accent: "#0f766e",
  bg: "#f4f6fa",
  surface: "#ffffff",
  text: "#111827",
  muted: "#4b5563",
  danger: "#b91c1c",
};

export const DEFAULT_DARK: PaletteDraft = {
  primary: "#93b4ff",
  accent: "#5eead4",
  bg: "#0f172a",
  surface: "#1e293b",
  text: "#f1f5f9",
  muted: "#cbd5e1",
  danger: "#fca5a5",
};

export const EMPTY_TOKENS: TokensDraft = {
  logoUrl: "",
  radius: "",
  spacing: "",
  shadow: "",
  buttonStyle: "",
  logoPosition: "",
  light: undefined,
  dark: undefined,
  texts: {},
};

export const EMPTY_DRAFT: BrandingDraft = {
  ...EMPTY_TOKENS,
  faviconUrl: "",
  colorScheme: "",
  fontFamily: "",
  fontCssUrl: "",
  screens: {},
  notificationTexts: {},
};

const s = (v: unknown): string => (typeof v === "string" ? v : "");
const n = (v: unknown): string => (typeof v === "number" ? String(v) : "");

function palette(v: unknown): PaletteDraft | undefined {
  if (!isRecord(v)) return undefined;
  const out: Record<string, string> = {};
  for (const key of PALETTE_KEYS) {
    const c = v[key];
    if (typeof c !== "string") return undefined;
    out[key] = c;
  }
  return out as PaletteDraft;
}

function texts(v: unknown): TextsDraft {
  if (!isRecord(v)) return {};
  const out: Record<string, Record<string, string>> = {};
  for (const [lang, bundle] of Object.entries(v)) {
    if (!isRecord(bundle)) continue;
    out[lang] = Object.fromEntries(
      Object.entries(bundle).filter((e): e is [string, string] => typeof e[1] === "string"),
    );
  }
  return out;
}

function tokensOf(v: Readonly<Record<string, unknown>>): TokensDraft {
  const pal = isRecord(v.palette) ? v.palette : {};
  return {
    logoUrl: s(v.logoUrl),
    radius: n(v.radius),
    spacing: n(v.spacing),
    shadow: s(v.shadow),
    buttonStyle: s(v.buttonStyle),
    logoPosition: s(v.logoPosition),
    light: palette(pal.light),
    dark: palette(pal.dark),
    texts: texts(v.texts),
  };
}

export function docToDraft(raw: unknown): BrandingDraft {
  if (!isRecord(raw)) return EMPTY_DRAFT;
  const screens: Record<string, TokensDraft> = {};
  if (isRecord(raw.screens)) {
    for (const [id, tokens] of Object.entries(raw.screens)) {
      if (isRecord(tokens)) screens[id] = tokensOf(tokens);
    }
  }
  return {
    ...tokensOf(raw),
    faviconUrl: s(raw.faviconUrl),
    colorScheme: s(raw.colorScheme),
    fontFamily: s(raw.fontFamily),
    fontCssUrl: s(raw.fontCssUrl),
    screens,
    notificationTexts: texts(raw.notificationTexts),
  };
}

function cleanTexts(t: TextsDraft): Record<string, Record<string, string>> | undefined {
  const out: Record<string, Record<string, string>> = {};
  for (const [lang, bundle] of Object.entries(t)) {
    const clean = Object.fromEntries(Object.entries(bundle).filter(([, v]) => v.trim() !== ""));
    if (Object.keys(clean).length > 0) out[lang] = clean;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function tokensToDoc(d: TokensDraft): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (d.logoUrl.trim() !== "") out.logoUrl = d.logoUrl.trim();
  if (d.radius.trim() !== "") out.radius = Number(d.radius);
  if (d.spacing.trim() !== "") out.spacing = Number(d.spacing);
  if (d.shadow !== "") out.shadow = d.shadow;
  if (d.buttonStyle !== "") out.buttonStyle = d.buttonStyle;
  if (d.logoPosition !== "") out.logoPosition = d.logoPosition;
  if (d.light !== undefined || d.dark !== undefined) {
    out.palette = {
      ...(d.light === undefined ? {} : { light: d.light }),
      ...(d.dark === undefined ? {} : { dark: d.dark }),
    };
  }
  const t = cleanTexts(d.texts);
  if (t !== undefined) out.texts = t;
  return out;
}

/** Documento para el PUT (reemplaza el anterior): solo lo que la persona completó. */
export function draftToDoc(d: BrandingDraft): Record<string, unknown> {
  const out: Record<string, unknown> = tokensToDoc(d);
  if (d.faviconUrl.trim() !== "") out.faviconUrl = d.faviconUrl.trim();
  if (d.colorScheme !== "") out.colorScheme = d.colorScheme;
  if (d.fontFamily.trim() !== "") out.fontFamily = d.fontFamily.trim();
  if (d.fontCssUrl.trim() !== "") out.fontCssUrl = d.fontCssUrl.trim();
  const screens: Record<string, unknown> = {};
  for (const [id, tokens] of Object.entries(d.screens)) {
    const doc = tokensToDoc(tokens);
    if (Object.keys(doc).length > 0) screens[id] = doc;
  }
  if (Object.keys(screens).length > 0) out.screens = screens;
  const nt = cleanTexts(d.notificationTexts);
  if (nt !== undefined) out.notificationTexts = nt;
  return out;
}

// ---------------------------------------------------------------- contraste (WCAG 2.x), solo aviso

function channel(c: number): number {
  const v = c / 255;
  return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const x = Number.parseInt(hex.slice(1), 16);
  return (
    0.2126 * channel((x >> 16) & 255) + 0.7152 * channel((x >> 8) & 255) + 0.0722 * channel(x & 255)
  );
}

export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((p, q) => q - p) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

export const MIN_CONTRAST = 4.5;

/** Avisos de contraste AA (texto sobre fondo y sobre superficie) de una paleta; el servidor rechaza lo que no cumple. */
export function contrastWarnings(
  p: PaletteDraft | undefined,
  t: Translate = makeTranslate("es"),
): readonly string[] {
  if (p === undefined) return [];
  const valid = (c: string): boolean => /^#[0-9a-fA-F]{6}$/.test(c);
  if (![p.text, p.bg, p.surface].every(valid)) return [];
  const out: string[] = [];
  const onBg = contrastRatio(p.text, p.bg);
  const onSurface = contrastRatio(p.text, p.surface);
  if (onBg < MIN_CONTRAST) out.push(t("branding.contrast.onBg", { ratio: onBg.toFixed(1) }));
  if (onSurface < MIN_CONTRAST)
    out.push(t("branding.contrast.onSurface", { ratio: onSurface.toFixed(1) }));
  return out;
}
