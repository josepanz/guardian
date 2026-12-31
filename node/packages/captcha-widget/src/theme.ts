// Tokens de tema del widget por atributo (`theme`, `primary`, `radius`). Patrón: validación pura y
// cerrada — un valor fuera de forma se descarta (nunca se concatena en CSS ni en una URL sin
// validar); el iframe los aplica SOLO por CSSOM. Mismos nombres que los tokens de branding
// (`--gd-primary`, `--gd-radius`; ver docs/THEMING.md).
export type ThemeMode = "light" | "dark" | "auto";

export const THEME_MODES = ["light", "dark", "auto"] as const;

/** Modo de tema de un conjunto cerrado; cualquier otra cosa es `undefined`. */
export const parseThemeMode = (v: unknown): ThemeMode | undefined =>
  THEME_MODES.find((m) => m === v);

export interface ThemeTokens {
  readonly theme?: ThemeMode;
  /** `#RRGGBB`. */
  readonly primary?: string;
  /** Entero entre 0 y 24 (px). */
  readonly radius?: number;
}

const HEX = /^#[0-9a-fA-F]{6}$/;

/** Valida los tres tokens (cualquier cosa fuera de forma queda fuera del resultado). */
export function parseThemeTokens(raw: {
  readonly theme?: unknown;
  readonly primary?: unknown;
  readonly radius?: unknown;
}): ThemeTokens {
  const out: { theme?: ThemeMode; primary?: string; radius?: number } = {};
  const { theme, primary, radius } = raw;
  const mode = parseThemeMode(theme);
  if (mode !== undefined) out.theme = mode;
  if (typeof primary === "string" && HEX.test(primary)) out.primary = primary.toLowerCase();
  const r = typeof radius === "string" && /^\d{1,2}$/.test(radius) ? Number(radius) : radius;
  if (typeof r === "number" && Number.isInteger(r) && r >= 0 && r <= 24) out.radius = r;
  return out;
}

/** Los tokens como parámetros de la URL del iframe (el servidor los vuelve a validar). */
export function themeQuery(tokens: ThemeTokens): readonly (readonly [string, string])[] {
  return [
    ...(tokens.theme === undefined ? [] : [["theme", tokens.theme] as const]),
    ...(tokens.primary === undefined ? [] : [["primary", tokens.primary.slice(1)] as const]),
    ...(tokens.radius === undefined ? [] : [["radius", String(tokens.radius)] as const]),
  ];
}

/** Lo inverso para el iframe: lee los `data-*` que escribió el servidor (ya validados dos veces). */
export function themeFromData(data: {
  readonly theme?: string | undefined;
  readonly primary?: string | undefined;
  readonly radius?: string | undefined;
}): ThemeTokens {
  return parseThemeTokens({
    theme: data.theme,
    primary: data.primary === undefined ? undefined : `#${data.primary}`,
    radius: data.radius,
  });
}

/** Colores base del frame según el modo efectivo. */
export interface FramePalette {
  readonly text: string;
  readonly bg: string;
  readonly track: string;
  readonly border: string;
  readonly primary: string;
  /** Tarjeta de estado (verificando / completo): base neutra con borde suave. */
  readonly card: string;
  readonly cardBorder: string;
  /** Texto secundario (pie). */
  readonly muted: string;
  /** Verde suave del escudo de verificación completa. */
  readonly success: string;
}

export function framePalette(tokens: ThemeTokens, prefersDark: boolean): FramePalette {
  const dark = tokens.theme === "dark" || (tokens.theme !== "light" && prefersDark);
  return {
    text: dark ? "#f3f4f6" : "#1a1a1a",
    bg: dark ? "#1f2937" : "transparent",
    track: dark ? "#374151" : "#e5e7eb",
    border: dark ? "#9ca3af" : "#6b7280",
    primary: tokens.primary ?? (dark ? "#60a5fa" : "#2563eb"),
    card: dark ? "#1b1e23" : "#ffffff",
    cardBorder: dark ? "#2e333a" : "#e3e5e8",
    muted: dark ? "#9ca3af" : "#6b7280",
    success: dark ? "#5fb98a" : "#2f9e66",
  };
}
