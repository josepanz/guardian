// Aplicación del branding a la UI. Patrón: función pura sobre el DOM — el documento que llega de la
// API (`GET /v1/tenants/:slug/branding`, `GET /v1/platform/branding`) se revalida acá (hex, rangos,
// https, familia de fuente) y se aplica SOLO con `style.setProperty` (CSSOM) sobre variables `--gd-*`
// y con `<link rel=stylesheet>` para la fuente: nada de CSS ni HTML del tenant, y compatible con una
// CSP sin `unsafe-inline`. Es API pública versionada (ver docs/THEMING.md, `THEME_API_VERSION`).

export const THEME_API_VERSION = 1;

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
export interface SchemePalettes {
  readonly light?: Palette;
  readonly dark?: Palette;
}
export type ColorScheme = "light" | "dark" | "auto";
export type Shadow = "none" | "sm" | "md";
export type ButtonStyle = "solid" | "outline";
export type LogoPosition = "top" | "left";
export type TextsByLang = Readonly<Record<string, Readonly<Record<string, string>>>>;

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

export interface BrandingTokens extends ScreenTokens {
  readonly faviconUrl?: string;
  /** Compatibilidad con el documento de la oleada 5. */
  readonly primaryColor?: string;
  readonly accentColor?: string;
  readonly colorScheme?: ColorScheme;
  readonly fontFamily?: string;
  readonly fontCssUrl?: string;
  readonly screens?: Readonly<Record<string, ScreenTokens>>;
}

const HEX = /^#[0-9a-fA-F]{6}$/;
const FONT_FAMILY = /^[A-Za-z0-9 ,_-]{1,120}$/;
const SHADOWS: Readonly<Record<Shadow, string>> = {
  none: "none",
  sm: "0 1px 3px rgb(0 0 0 / 15%)",
  md: "0 4px 14px rgb(0 0 0 / 22%)",
};

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Solo https sin credenciales; todo lo demás (javascript:, data:, http:) se descarta. */
export function safeHttpsUrl(url: unknown): string | undefined {
  if (typeof url !== "string" || url.length > 500) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" && u.username === "" && u.password === "" ? url : undefined;
  } catch {
    return undefined;
  }
}

function parsePalette(v: unknown): Palette | undefined {
  if (!isRecord(v)) return undefined;
  const out: Record<string, string> = {};
  for (const key of PALETTE_KEYS) {
    const c = v[key];
    if (typeof c !== "string" || !HEX.test(c)) return undefined;
    out[key] = c.toLowerCase();
  }
  return out as unknown as Palette;
}

function parseScreen(v: unknown): ScreenTokens {
  if (!isRecord(v)) return {};
  const out: { -readonly [K in keyof ScreenTokens]: ScreenTokens[K] } = {};
  const logoUrl = safeHttpsUrl(v.logoUrl);
  if (logoUrl !== undefined) out.logoUrl = logoUrl;
  if (isRecord(v.palette)) {
    const light = parsePalette(v.palette.light);
    const dark = parsePalette(v.palette.dark);
    if (light !== undefined || dark !== undefined)
      out.palette = {
        ...(light === undefined ? {} : { light }),
        ...(dark === undefined ? {} : { dark }),
      };
  }
  if (typeof v.radius === "number" && Number.isInteger(v.radius) && v.radius >= 0 && v.radius <= 24)
    out.radius = v.radius;
  if (typeof v.spacing === "number" && v.spacing >= 0.75 && v.spacing <= 1.5)
    out.spacing = v.spacing;
  if (v.shadow === "none" || v.shadow === "sm" || v.shadow === "md") out.shadow = v.shadow;
  if (v.buttonStyle === "solid" || v.buttonStyle === "outline") out.buttonStyle = v.buttonStyle;
  if (v.logoPosition === "top" || v.logoPosition === "left") out.logoPosition = v.logoPosition;
  if (isRecord(v.texts)) {
    const texts: Record<string, Record<string, string>> = {};
    for (const [lang, bundle] of Object.entries(v.texts)) {
      if (!/^[a-z]{2}$/.test(lang) || !isRecord(bundle)) continue;
      const clean = Object.fromEntries(
        Object.entries(bundle).filter((e): e is [string, string] => typeof e[1] === "string"),
      );
      if (Object.keys(clean).length > 0) texts[lang] = clean;
    }
    if (Object.keys(texts).length > 0) out.texts = texts;
  }
  return out;
}

/** Lectura defensiva del documento público: lo que no valida se descarta, nunca se aplica. */
export function parseBrandingTokens(v: unknown): BrandingTokens {
  if (!isRecord(v)) return {};
  const out: { -readonly [K in keyof BrandingTokens]: BrandingTokens[K] } = { ...parseScreen(v) };
  const favicon = safeHttpsUrl(v.faviconUrl);
  if (favicon !== undefined) out.faviconUrl = favicon;
  for (const key of ["primaryColor", "accentColor"] as const) {
    const c = v[key];
    if (typeof c === "string" && HEX.test(c)) out[key] = c.toLowerCase();
  }
  if (v.colorScheme === "light" || v.colorScheme === "dark" || v.colorScheme === "auto")
    out.colorScheme = v.colorScheme;
  if (typeof v.fontFamily === "string" && FONT_FAMILY.test(v.fontFamily))
    out.fontFamily = v.fontFamily;
  const font = safeHttpsUrl(v.fontCssUrl);
  if (font !== undefined) out.fontCssUrl = font;
  if (isRecord(v.screens)) {
    const screens: Record<string, ScreenTokens> = {};
    for (const [id, tokens] of Object.entries(v.screens)) {
      if (/^[a-z][a-z-]{0,30}$/.test(id)) screens[id] = parseScreen(tokens);
    }
    out.screens = screens;
  }
  return out;
}

/** Mezcla los tokens de una pantalla sobre el global (la pantalla manda, campo a campo). */
export function resolveScreenTokens(doc: BrandingTokens, screen: string | undefined): ScreenTokens {
  const over = screen === undefined ? undefined : doc.screens?.[screen];
  const base: ScreenTokens = {
    ...(doc.logoUrl === undefined ? {} : { logoUrl: doc.logoUrl }),
    ...(doc.palette === undefined ? {} : { palette: doc.palette }),
    ...(doc.radius === undefined ? {} : { radius: doc.radius }),
    ...(doc.spacing === undefined ? {} : { spacing: doc.spacing }),
    ...(doc.shadow === undefined ? {} : { shadow: doc.shadow }),
    ...(doc.buttonStyle === undefined ? {} : { buttonStyle: doc.buttonStyle }),
    ...(doc.logoPosition === undefined ? {} : { logoPosition: doc.logoPosition }),
    ...(doc.texts === undefined ? {} : { texts: doc.texts }),
  };
  if (over === undefined) return base;
  const texts: Record<string, Record<string, string>> = {};
  for (const [lang, bundle] of Object.entries(base.texts ?? {})) texts[lang] = { ...bundle };
  for (const [lang, bundle] of Object.entries(over.texts ?? {}))
    texts[lang] = { ...(texts[lang] ?? {}), ...bundle };
  return {
    ...base,
    ...over,
    ...(base.palette === undefined && over.palette === undefined
      ? {}
      : { palette: { ...(base.palette ?? {}), ...(over.palette ?? {}) } }),
    ...(Object.keys(texts).length === 0 ? {} : { texts }),
  };
}

export interface ApplyBrandingOptions {
  /** Orígenes https permitidos para `fontCssUrl` (por defecto ninguno: la fuente se ignora). */
  readonly fontOrigins?: readonly string[];
  /** Pantalla a la que se aplican los tokens mezclados (`screens.<screenId>`). */
  readonly screen?: string;
  /** Ancla del documento donde van el favicon y la fuente (default: `root.ownerDocument`). */
  readonly document?: Document;
  /** Con `false` no toca favicon ni fuente (para aplicar solo variables a un subárbol). Default `true`. */
  readonly links?: boolean;
  /** Prefiere oscuro cuando `colorScheme` es `auto` (inyectable en tests). */
  readonly prefersDark?: boolean;
}

const VAR_PREFIX = "--gd-";
const PALETTE_VARS: Readonly<Record<PaletteKey, string>> = {
  primary: "primary",
  accent: "accent",
  bg: "bg",
  surface: "surface",
  text: "text",
  muted: "muted",
  danger: "danger",
};

const FONT_LINK = "data-gd-font";
const FAVICON_LINK = "data-gd-favicon";

function setLink(doc: Document, attr: string, rel: string, href: string | undefined): void {
  const existing = doc.head.querySelector(`link[${attr}]`);
  if (href === undefined) {
    existing?.remove();
    return;
  }
  const link = existing ?? doc.createElement("link");
  link.setAttribute("rel", rel);
  link.setAttribute("href", href);
  link.setAttribute(attr, "");
  if (existing === null) doc.head.append(link);
}

/** Texto legible (`#ffffff` o `#111111`) sobre un color `#RRGGBB`, por luminancia WCAG. */
export function readableOn(hex: string): string {
  const n = Number.parseInt(hex.slice(1), 16);
  const lin = (c: number): number => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  const lum = 0.2126 * lin((n >> 16) & 255) + 0.7152 * lin((n >> 8) & 255) + 0.0722 * lin(n & 255);
  return lum > 0.179 ? "#111111" : "#ffffff";
}

/** ¿El origen de `url` está en la lista permitida? (comparación exacta de origen https). */
export function fontOriginAllowed(url: string, allowed: readonly string[]): boolean {
  const safe = safeHttpsUrl(url);
  return safe !== undefined && allowed.includes(new URL(safe).origin);
}

/**
 * Esquema efectivo: `light`/`dark` fijos, o `auto` siguiendo `prefers-color-scheme`. Se refleja en
 * `data-gd-scheme` (para que un `custom.css` pueda apuntarlo) y en `color-scheme`.
 */
export function effectiveScheme(doc: BrandingTokens, prefersDark: boolean): "light" | "dark" {
  const scheme = doc.colorScheme ?? "auto";
  return scheme === "auto" ? (prefersDark ? "dark" : "light") : scheme;
}

/**
 * Aplica el documento de branding a `root` (normalmente `document.documentElement`). Devuelve el
 * esquema efectivo. Idempotente: volver a llamarla reemplaza lo anterior; un token ausente limpia
 * la variable para que valga el CSS por defecto.
 */
export function applyBranding(
  root: HTMLElement,
  input: BrandingTokens,
  options: ApplyBrandingOptions = {},
): "light" | "dark" {
  const doc = parseBrandingTokens(input);
  const tokens = resolveScreenTokens(doc, options.screen);
  const prefersDark =
    options.prefersDark ??
    (typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
      : false);
  const scheme = effectiveScheme(doc, prefersDark);
  const set = (name: string, value: string | undefined): void => {
    if (value === undefined) root.style.removeProperty(`${VAR_PREFIX}${name}`);
    else root.style.setProperty(`${VAR_PREFIX}${name}`, value);
  };
  const palette = tokens.palette?.[scheme];
  for (const key of PALETTE_KEYS) {
    // Compatibilidad: `primaryColor`/`accentColor` valen cuando no hay paleta.
    const legacy =
      key === "primary" ? doc.primaryColor : key === "accent" ? doc.accentColor : undefined;
    set(PALETTE_VARS[key], palette?.[key] ?? legacy);
  }
  const primary = palette?.primary ?? doc.primaryColor;
  set("on-primary", primary === undefined ? undefined : readableOn(primary));
  set("radius", tokens.radius === undefined ? undefined : `${String(tokens.radius)}px`);
  set("spacing", tokens.spacing === undefined ? undefined : String(tokens.spacing));
  set("shadow", tokens.shadow === undefined ? undefined : SHADOWS[tokens.shadow]);
  set("font-family", doc.fontFamily);
  root.dataset.gdScheme = scheme;
  root.dataset.gdButton = tokens.buttonStyle ?? "solid";
  root.dataset.gdLogo = tokens.logoPosition ?? "top";
  root.style.setProperty("color-scheme", scheme);
  if (options.links === false) return scheme;
  const target = options.document ?? root.ownerDocument;
  setLink(target, FAVICON_LINK, "icon", doc.faviconUrl);
  const font =
    doc.fontCssUrl !== undefined && fontOriginAllowed(doc.fontCssUrl, options.fontOrigins ?? [])
      ? doc.fontCssUrl
      : undefined;
  setLink(target, FONT_LINK, "stylesheet", font);
  return scheme;
}

/**
 * Configuración de despliegue que el contenedor nginx publica en `/theme/config.json`
 * (`{"fontOrigins": ["https://fonts.example.com"]}`, derivada de `GUARDIAN_CSP_STYLE_ORIGINS`). Si no
 * existe (desarrollo) o es inválida, no hay orígenes permitidos y la fuente del tenant se ignora.
 */
export async function loadThemeConfig(
  fetchFn: (input: string) => Promise<Response> = (i) => fetch(i),
  path = "/theme/config.json",
): Promise<{ readonly fontOrigins: readonly string[] }> {
  try {
    const res = await fetchFn(path);
    const body: unknown = res.ok ? await res.json() : undefined;
    const raw = isRecord(body) && Array.isArray(body.fontOrigins) ? body.fontOrigins : [];
    const fontOrigins = raw.flatMap((o): string[] => {
      const url = safeHttpsUrl(o);
      return url !== undefined && new URL(url).origin === url ? [url] : [];
    });
    return { fontOrigins };
  } catch {
    return { fontOrigins: [] };
  }
}
