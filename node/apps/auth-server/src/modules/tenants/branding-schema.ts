// Esquema de branding (tenant y plataforma). Patrón: whitelist + validación pura — el documento que
// entra por la API se valida token por token (422 con razones de un conjunto cerrado, sin eco del
// valor) y el que sale a las UI públicas pasa otra vez por la misma validación (`projectBranding`):
// un `settings` mal formado en la base no puede inyectar nada. No hay CSS, HTML ni URLs que no sean
// https; la fuente solo puede venir de orígenes permitidos por entorno. Los textos del tenant se
// guardan crudos (sin caracteres de control) y se ESCAPAN al usarse (`escapeTenantText`).
//
// Catálogo de pantallas (`SCREEN_IDS`, versión `SCREEN_CATALOG_VERSION`): lista cerrada de las
// pantallas personalizables. Agregar una pantalla sube la versión; nunca se reutiliza un id.

export const SCREEN_CATALOG_VERSION = 7;

export const LOGIN_UI_SCREENS = [
  "login",
  "mfa",
  "passkey",
  "recovery",
  "consent",
  "account",
  "error",
  "logout",
  "device",
  // versión 6 (oleada 19d)
  "terms",
] as const;

export const ADMIN_CONSOLE_SCREENS = [
  "admin-home",
  "admin-tenants",
  "admin-users",
  "admin-roles",
  "admin-sources",
  "admin-consumers",
  "admin-clients",
  "admin-captcha",
  "admin-approvals",
  "admin-audit",
  "admin-master-keys",
  "admin-providers",
  "admin-login-policy",
  "admin-branding",
  "admin-data-audit",
  // versión 2 (oleada 14f)
  "admin-oauth-clients",
  "admin-trusted-issuers",
  "admin-webhooks",
  "admin-signing-keys",
  "admin-maintenance",
  // versión 4 (oleada 15a)
  "admin-email-rules",
  // versión 5 (oleada 18b)
  "admin-resources",
  // versión 6 (oleada 19d)
  "admin-legal",
  // versión 7 (oleada 22)
  "admin-attributes",
] as const;

export const SCREEN_IDS = [
  ...LOGIN_UI_SCREENS,
  ...ADMIN_CONSOLE_SCREENS,
  "captcha-widget",
  "email",
  "sms",
] as const;

export type ScreenId = (typeof SCREEN_IDS)[number];
export const isScreenId = (v: unknown): v is ScreenId =>
  typeof v === "string" && (SCREEN_IDS as readonly string[]).includes(v);

// ---------------------------------------------------------------- tipos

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
export type Palette = Readonly<Record<PaletteKey, string>>;
export type SchemePalettes = Readonly<{ light?: Palette; dark?: Palette }>;

export type ColorScheme = "light" | "dark" | "auto";
export type Shadow = "none" | "sm" | "md";
export type ButtonStyle = "solid" | "outline";
export type LogoPosition = "top" | "left";
export type TextBundle = Readonly<Record<string, string>>;
export type TextsByLang = Readonly<Record<string, TextBundle>>;

/** Tokens que una pantalla puede pisar sobre el global. */
export interface ScreenTokens {
  readonly logoUrl?: string;
  readonly palette?: SchemePalettes;
  readonly radius?: number;
  readonly spacing?: number;
  readonly shadow?: Shadow;
  readonly buttonStyle?: ButtonStyle;
  readonly logoPosition?: LogoPosition;
  readonly texts?: TextsByLang;
}

export interface BrandingDoc extends ScreenTokens {
  readonly faviconUrl?: string;
  /** Compatibilidad con el documento de la oleada 5; `palette.*.primary/accent` tiene precedencia. */
  readonly primaryColor?: string;
  readonly accentColor?: string;
  readonly colorScheme?: ColorScheme;
  readonly fontFamily?: string;
  readonly fontCssUrl?: string;
  readonly screens?: Readonly<Partial<Record<ScreenId, ScreenTokens>>>;
  readonly notificationTexts?: TextsByLang;
}

// ---------------------------------------------------------------- constantes

export const TEXT_KEYS = ["loginTitle", "loginSubtitle", "consentTitle", "footer"] as const;
export const NOTIFICATION_TEXT_KEYS = [
  "emailSubject",
  "emailHeader",
  "emailFooter",
  "smsPrefix",
] as const;
const NOTIFICATION_TEXT_MAX: Readonly<Record<string, number>> = {
  emailSubject: 120,
  emailHeader: 200,
  emailFooter: 300,
  smsPrefix: 30,
};
const TEXT_MAX = 200;
const MAX_LANGS = 10;
export const MIN_CONTRAST = 4.5;

const HEX = /^#[0-9a-fA-F]{6}$/;
const LANG = /^[a-z]{2}$/;
const CONTROL = /[\u0000-\u001f\u007f]/;
const HTTPS = /^https:\/\/[^\s"'<>()\\]{1,500}$/;
const FONT_FAMILY = /^[A-Za-z0-9 ,_-]{1,120}$/;

const COLOR_SCHEMES: readonly string[] = ["light", "dark", "auto"];
const SHADOWS: readonly string[] = ["none", "sm", "md"];
const BUTTON_STYLES: readonly string[] = ["solid", "outline"];
const LOGO_POSITIONS: readonly string[] = ["top", "left"];

const record = (v: unknown): Readonly<Record<string, unknown>> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Readonly<Record<string, unknown>>)
    : undefined;

// ---------------------------------------------------------------- contraste (WCAG 2.x)

function channel(c: number): number {
  const s = c / 255;
  return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

/** Luminancia relativa de un `#RRGGBB`. */
export function luminance(hex: string): number {
  const n = Number.parseInt(hex.slice(1), 16);
  return (
    0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255)
  );
}

/** Relación de contraste WCAG entre dos colores `#RRGGBB` (de 1 a 21). */
export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

// ---------------------------------------------------------------- validación

export interface BrandingContext {
  /** Orígenes (https) permitidos para `fontCssUrl` (`GUARDIAN_BRANDING_FONT_ORIGINS`). */
  readonly fontOrigins: readonly string[];
}

export interface ValidatedBranding {
  readonly reasons: readonly string[];
  readonly doc: BrandingDoc;
}

type Out = Record<string, unknown>;

function httpsUrl(v: unknown): string | undefined {
  if (typeof v !== "string" || !HTTPS.test(v)) return undefined;
  try {
    const u = new URL(v);
    return u.protocol === "https:" && u.username === "" && u.password === "" ? v : undefined;
  } catch {
    return undefined;
  }
}

type FontResult =
  | { readonly ok: true; readonly url: string }
  | { readonly ok: false; readonly reason: "URL_INVALID:fontCssUrl" | "FONT_ORIGIN_NOT_ALLOWED" };

function fontCssUrl(v: unknown, ctx: BrandingContext): FontResult {
  const url = httpsUrl(v);
  if (url === undefined) return { ok: false, reason: "URL_INVALID:fontCssUrl" };
  return ctx.fontOrigins.includes(new URL(url).origin)
    ? { ok: true, url }
    : { ok: false, reason: "FONT_ORIGIN_NOT_ALLOWED" };
}

function palette(v: unknown, where: string, reasons: string[]): Palette | undefined {
  const p = record(v);
  if (p === undefined) {
    reasons.push(`PALETTE_INVALID:${where}`);
    return undefined;
  }
  for (const key of Object.keys(p)) {
    if (!(PALETTE_KEYS as readonly string[]).includes(key))
      reasons.push(`UNKNOWN_FIELD:${where}.${key.slice(0, 30)}`);
  }
  const out: Record<string, string> = {};
  for (const key of PALETTE_KEYS) {
    const c = p[key];
    if (c === undefined) reasons.push(`PALETTE_INCOMPLETE:${where}.${key}`);
    else if (typeof c !== "string" || !HEX.test(c)) reasons.push(`COLOR_INVALID:${where}.${key}`);
    else out[key] = c.toLowerCase();
  }
  if (Object.keys(out).length !== PALETTE_KEYS.length) return undefined;
  const pal = out as unknown as Palette;
  // Contraste AA del texto sobre el fondo y sobre la superficie.
  if (contrastRatio(pal.text, pal.bg) < MIN_CONTRAST) reasons.push(`CONTRAST:text-on-bg:${where}`);
  if (contrastRatio(pal.text, pal.surface) < MIN_CONTRAST)
    reasons.push(`CONTRAST:text-on-surface:${where}`);
  return pal;
}

function schemePalettes(v: unknown, where: string, reasons: string[]): SchemePalettes | undefined {
  const s = record(v);
  if (s === undefined) {
    reasons.push(`PALETTE_INVALID:${where}`);
    return undefined;
  }
  const out: { light?: Palette; dark?: Palette } = {};
  for (const key of Object.keys(s)) {
    if (key !== "light" && key !== "dark")
      reasons.push(`UNKNOWN_FIELD:${where}.${key.slice(0, 30)}`);
  }
  for (const scheme of ["light", "dark"] as const) {
    if (s[scheme] === undefined) continue;
    const p = palette(s[scheme], `${where}.${scheme}`, reasons);
    if (p !== undefined) out[scheme] = p;
  }
  return out;
}

function texts(
  v: unknown,
  where: string,
  keys: readonly string[],
  maxOf: (key: string) => number,
  reasons: string[],
): TextsByLang | undefined {
  const t = record(v);
  if (t === undefined) {
    reasons.push(`TEXTS_INVALID:${where}`);
    return undefined;
  }
  const langs = Object.keys(t);
  if (langs.length > MAX_LANGS) reasons.push(`TOO_MANY_LANGS:${where}`);
  const out: Record<string, TextBundle> = {};
  for (const lang of langs.slice(0, MAX_LANGS)) {
    const bundle = record(t[lang]);
    if (!LANG.test(lang) || bundle === undefined) {
      reasons.push(`TEXTS_INVALID:${where}.${lang.slice(0, 8)}`);
      continue;
    }
    const clean: Record<string, string> = {};
    for (const [key, value] of Object.entries(bundle)) {
      if (!keys.includes(key)) reasons.push(`UNKNOWN_FIELD:${where}.${lang}.${key.slice(0, 30)}`);
      else if (
        typeof value !== "string" ||
        value.length === 0 ||
        value.length > maxOf(key) ||
        CONTROL.test(value)
      ) {
        reasons.push(`TEXT_INVALID:${where}.${lang}.${key}`);
      } else clean[key] = value;
    }
    if (Object.keys(clean).length > 0) out[lang] = clean;
  }
  return out;
}

/** Campos comunes de pantalla (global y por pantalla). */
function screenTokens(
  input: Readonly<Record<string, unknown>>,
  where: string,
  out: Out,
  reasons: string[],
): void {
  const num = (key: string, min: number, max: number, integer: boolean): void => {
    const v = input[key];
    if (v === undefined) return;
    if (
      typeof v === "number" &&
      Number.isFinite(v) &&
      v >= min &&
      v <= max &&
      (!integer || Number.isInteger(v))
    ) {
      out[key] = v;
    } else reasons.push(`OUT_OF_RANGE:${where}${key}`);
  };
  const oneOf = (key: string, list: readonly string[]): void => {
    const v = input[key];
    if (v === undefined) return;
    if (typeof v === "string" && list.includes(v)) out[key] = v;
    else reasons.push(`INVALID_VALUE:${where}${key}`);
  };
  if (input.logoUrl !== undefined) {
    const url = httpsUrl(input.logoUrl);
    if (url === undefined) reasons.push(`URL_INVALID:${where}logoUrl`);
    else out.logoUrl = url;
  }
  if (input.palette !== undefined) {
    const p = schemePalettes(input.palette, `${where}palette`, reasons);
    if (p !== undefined) out.palette = p;
  }
  num("radius", 0, 24, true);
  num("spacing", 0.75, 1.5, false);
  oneOf("shadow", SHADOWS);
  oneOf("buttonStyle", BUTTON_STYLES);
  oneOf("logoPosition", LOGO_POSITIONS);
  if (input.texts !== undefined) {
    const t = texts(input.texts, `${where}texts`, TEXT_KEYS, () => TEXT_MAX, reasons);
    if (t !== undefined) out.texts = t;
  }
}

const SCREEN_KEYS = [
  "logoUrl",
  "palette",
  "radius",
  "spacing",
  "shadow",
  "buttonStyle",
  "logoPosition",
  "texts",
];
const GLOBAL_KEYS = [
  ...SCREEN_KEYS,
  "faviconUrl",
  "primaryColor",
  "accentColor",
  "colorScheme",
  "fontFamily",
  "fontCssUrl",
  "screens",
  "notificationTexts",
];

/** Valida el documento completo de branding (un PUT reemplaza el anterior). */
export function validateBranding(input: unknown, ctx: BrandingContext): ValidatedBranding {
  const reasons: string[] = [];
  const doc = record(input);
  if (doc === undefined) return { reasons: ["BRANDING_INVALID"], doc: {} };
  const out: Out = {};
  for (const key of Object.keys(doc)) {
    if (!GLOBAL_KEYS.includes(key)) reasons.push(`UNKNOWN_FIELD:${key.slice(0, 30)}`);
  }
  screenTokens(doc, "", out, reasons);
  if (doc.faviconUrl !== undefined) {
    const url = httpsUrl(doc.faviconUrl);
    if (url === undefined) reasons.push("URL_INVALID:faviconUrl");
    else out.faviconUrl = url;
  }
  for (const key of ["primaryColor", "accentColor"] as const) {
    const v = doc[key];
    if (v === undefined) continue;
    if (typeof v === "string" && HEX.test(v)) out[key] = v.toLowerCase();
    else reasons.push(`COLOR_INVALID:${key}`);
  }
  if (doc.colorScheme !== undefined) {
    if (typeof doc.colorScheme === "string" && COLOR_SCHEMES.includes(doc.colorScheme))
      out.colorScheme = doc.colorScheme;
    else reasons.push("INVALID_VALUE:colorScheme");
  }
  if (doc.fontFamily !== undefined) {
    if (typeof doc.fontFamily === "string" && FONT_FAMILY.test(doc.fontFamily))
      out.fontFamily = doc.fontFamily;
    else reasons.push("INVALID_VALUE:fontFamily");
  }
  if (doc.fontCssUrl !== undefined) {
    const f = fontCssUrl(doc.fontCssUrl, ctx);
    if (f.ok) out.fontCssUrl = f.url;
    else reasons.push(f.reason);
  }
  if (doc.notificationTexts !== undefined) {
    const t = texts(
      doc.notificationTexts,
      "notificationTexts",
      NOTIFICATION_TEXT_KEYS,
      (k) => NOTIFICATION_TEXT_MAX[k] ?? 0,
      reasons,
    );
    if (t !== undefined) out.notificationTexts = t;
  }
  if (doc.screens !== undefined) {
    const screens = record(doc.screens);
    if (screens === undefined) reasons.push("SCREENS_INVALID");
    else {
      const clean: Record<string, unknown> = {};
      for (const [id, raw] of Object.entries(screens)) {
        const tokens = record(raw);
        if (!isScreenId(id)) {
          reasons.push(`UNKNOWN_SCREEN:${id.slice(0, 30)}`);
          continue;
        }
        if (tokens === undefined) {
          reasons.push(`SCREEN_INVALID:${id}`);
          continue;
        }
        for (const key of Object.keys(tokens)) {
          if (!SCREEN_KEYS.includes(key))
            reasons.push(`UNKNOWN_FIELD:screens.${id}.${key.slice(0, 30)}`);
        }
        const o: Out = {};
        screenTokens(tokens, `screens.${id}.`, o, reasons);
        if (Object.keys(o).length > 0) clean[id] = o;
      }
      out.screens = clean;
    }
  }
  return { reasons, doc: out };
}

// ---------------------------------------------------------------- proyección pública

function lenientTexts(
  v: unknown,
  keys: readonly string[],
  maxOf: (key: string) => number,
): TextsByLang | undefined {
  const t = record(v);
  if (t === undefined) return undefined;
  const out: Record<string, TextBundle> = {};
  for (const lang of Object.keys(t).slice(0, MAX_LANGS)) {
    const bundle = record(t[lang]);
    if (!LANG.test(lang) || bundle === undefined) continue;
    const clean: Record<string, string> = {};
    for (const key of keys) {
      const value = bundle[key];
      if (
        typeof value === "string" &&
        value.length > 0 &&
        value.length <= maxOf(key) &&
        !CONTROL.test(value)
      ) {
        clean[key] = value;
      }
    }
    if (Object.keys(clean).length > 0) out[lang] = clean;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Textos de notificación del tenant para un idioma (revalidados; lo inválido se descarta). */
export function projectNotificationTexts(stored: unknown, locale: string): TextBundle | undefined {
  const branding = record(stored);
  const all = lenientTexts(
    branding?.notificationTexts,
    NOTIFICATION_TEXT_KEYS,
    (k) => NOTIFICATION_TEXT_MAX[k] ?? 0,
  );
  return all?.[locale];
}

/**
 * Lo que sale a las UI públicas: el documento guardado revalidado (lo que no valide se descarta
 * en silencio; nunca se rechaza la lectura) y con la fuente sujeta a la lista de orígenes vigente.
 */
export function projectBrandingDoc(stored: unknown, ctx: BrandingContext): BrandingDoc {
  const doc = record(stored);
  if (doc === undefined) return {};
  const pieces: Out = {};
  // Se revalida cada clave por separado: una mala no arrastra a las buenas.
  for (const [key, value] of Object.entries(doc)) {
    if (!GLOBAL_KEYS.includes(key)) continue;
    if (key === "texts") {
      // Los textos se conservan clave por clave (un documento viejo con una clave de más no los pierde).
      const lenient = lenientTexts(value, TEXT_KEYS, () => TEXT_MAX);
      if (lenient !== undefined) pieces.texts = lenient;
      continue;
    }
    const { reasons, doc: one } = validateBranding({ [key]: value }, ctx);
    if (reasons.length === 0) Object.assign(pieces, one);
    else if (key === "screens") {
      const screens = record(value) ?? {};
      const kept: Record<string, unknown> = {};
      for (const [id, tokens] of Object.entries(screens)) {
        const r = validateBranding({ screens: { [id]: tokens } }, ctx);
        if (r.reasons.length === 0 && r.doc.screens?.[id as ScreenId] !== undefined) {
          kept[id] = r.doc.screens[id as ScreenId];
        }
      }
      if (Object.keys(kept).length > 0) pieces.screens = kept;
    }
  }
  return pieces;
}

/** Mezcla los tokens de una pantalla sobre el global (la pantalla manda, campo a campo). */
export function resolveScreen(doc: BrandingDoc, screen: ScreenId): ScreenTokens {
  const over = doc.screens?.[screen] ?? {};
  const mergedTexts: Record<string, TextBundle> = { ...(doc.texts ?? {}) };
  for (const [lang, bundle] of Object.entries(over.texts ?? {})) {
    mergedTexts[lang] = { ...(mergedTexts[lang] ?? {}), ...bundle };
  }
  const palette: { light?: Palette; dark?: Palette } = {
    ...(doc.palette ?? {}),
    ...(over.palette ?? {}),
  };
  const flat: Record<string, unknown> = {};
  for (const key of [
    "logoUrl",
    "radius",
    "spacing",
    "shadow",
    "buttonStyle",
    "logoPosition",
  ] as const) {
    const v = over[key] ?? doc[key];
    if (v !== undefined) flat[key] = v;
  }
  return {
    ...flat,
    ...(Object.keys(palette).length > 0 ? { palette } : {}),
    ...(Object.keys(mergedTexts).length > 0 ? { texts: mergedTexts } : {}),
  };
}

// ---------------------------------------------------------------- escape de textos del tenant

const ENTITIES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

/**
 * Escape de un texto del tenant para cualquier destino (texto plano o HTML): sin caracteres de
 * control (ni saltos de línea: no puede abrir cabeceras ni líneas nuevas) y con `& < > " '`
 * convertidos en entidades. Los códigos y enlaces los arma siempre el servidor, nunca el tenant.
 */
export function escapeTenantText(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/[&<>"']/g, (c) => ENTITIES[c] ?? c);
}
