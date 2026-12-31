// Opciones del widget con valores de un conjunto cerrado. Patrón: validación pura y tolerante —
// un valor fuera de forma se descarta (queda el default), nunca se concatena en una URL, un selector
// ni CSS. Las usan el web component (atributos), React (props), la API JS y el iframe (data-*).
export const WIDGET_MODES = ["managed", "non_interactive", "invisible"] as const;
export const APPEARANCES = ["always", "execute", "interaction-only"] as const;
export const EXECUTIONS = ["render", "execute"] as const;
export const RETRIES = ["auto", "never"] as const;
export const REFRESH_EXPIRED = ["auto", "manual", "never"] as const;
export const SIZES = ["normal", "compact", "flexible"] as const;

export type WidgetMode = (typeof WIDGET_MODES)[number];
export type Appearance = (typeof APPEARANCES)[number];
export type Execution = (typeof EXECUTIONS)[number];
export type RetryMode = (typeof RETRIES)[number];
export type RefreshExpired = (typeof REFRESH_EXPIRED)[number];
export type WidgetSize = (typeof SIZES)[number];

/** Idiomas que se le pueden pedir al proveedor externo (los del widget). */
export const PROVIDER_LANGUAGES = ["es", "en", "pt"] as const;
export type ProviderLanguage = (typeof PROVIDER_LANGUAGES)[number];

const pick = <T extends string>(list: readonly T[], v: unknown): T | undefined =>
  list.find((x) => x === v);

export const parseMode = (v: unknown): WidgetMode | undefined => pick(WIDGET_MODES, v);
export const parseAppearance = (v: unknown): Appearance | undefined => pick(APPEARANCES, v);
export const parseExecution = (v: unknown): Execution | undefined => pick(EXECUTIONS, v);
export const parseRetry = (v: unknown): RetryMode | undefined => pick(RETRIES, v);
export const parseRefreshExpired = (v: unknown): RefreshExpired | undefined =>
  pick(REFRESH_EXPIRED, v);
export const parseSize = (v: unknown): WidgetSize | undefined => pick(SIZES, v);

export const parseProviderLanguage = (v: unknown): ProviderLanguage | undefined =>
  pick(PROVIDER_LANGUAGES, v);

/** Idioma del proveedor a partir del `locale` del widget (`es-PY` -> `es`); otro idioma, ninguno. */
export const providerLanguageOf = (locale: unknown): ProviderLanguage | undefined =>
  typeof locale === "string" && /^[A-Za-z]{2}([-_]|$)/.test(locale)
    ? parseProviderLanguage(locale.slice(0, 2).toLowerCase())
    : undefined;

export const RETRY_INTERVAL_MIN_MS = 1000;
export const RETRY_INTERVAL_MAX_MS = 60_000;
export const RETRY_INTERVAL_DEFAULT_MS = 8000;

/** Milisegundos de reintento (número o texto numérico) entre 1 s y 60 s; fuera de rango se descarta. */
export function parseRetryInterval(v: unknown): number | undefined {
  const n = typeof v === "string" && /^\d{1,6}$/.test(v) ? Number(v) : v;
  return typeof n === "number" &&
    Number.isInteger(n) &&
    n >= RETRY_INTERVAL_MIN_MS &&
    n <= RETRY_INTERVAL_MAX_MS
    ? n
    : undefined;
}

const FIELD_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
/** Nombre del campo oculto del formulario. */
export const parseFieldName = (v: unknown): string | undefined =>
  typeof v === "string" && FIELD_NAME.test(v) ? v : undefined;

const CDATA = /^[A-Za-z0-9_.:+/=-]{1,255}$/;
/** Dato del integrador que viaja al servidor (misma regla que el servidor). */
export const parseCdata = (v: unknown): string | undefined =>
  typeof v === "string" && CDATA.test(v) ? v : undefined;

/** Valida las opciones de UI de cualquier origen (atributos, props, parámetros de render). */
export interface UiOptions {
  readonly mode?: WidgetMode;
  readonly appearance?: Appearance;
  readonly execution?: Execution;
  readonly retry?: RetryMode;
  readonly retryInterval?: number;
  readonly refreshExpired?: RefreshExpired;
  readonly size?: WidgetSize;
  /** Tamaño del proveedor externo dibujado en la página host. */
  readonly providerSize?: WidgetSize;
  readonly responseFieldName?: string;
}

export function parseUiOptions(raw: {
  readonly mode?: unknown;
  readonly appearance?: unknown;
  readonly execution?: unknown;
  readonly retry?: unknown;
  readonly retryInterval?: unknown;
  readonly refreshExpired?: unknown;
  readonly size?: unknown;
  readonly providerSize?: unknown;
  readonly responseFieldName?: unknown;
}): UiOptions {
  const out: { -readonly [K in keyof UiOptions]: UiOptions[K] } = {};
  const mode = parseMode(raw.mode);
  const appearance = parseAppearance(raw.appearance);
  const execution = parseExecution(raw.execution);
  const retry = parseRetry(raw.retry);
  const retryInterval = parseRetryInterval(raw.retryInterval);
  const refreshExpired = parseRefreshExpired(raw.refreshExpired);
  const size = parseSize(raw.size);
  const providerSize = parseSize(raw.providerSize);
  const responseFieldName = parseFieldName(raw.responseFieldName);
  if (mode !== undefined) out.mode = mode;
  if (appearance !== undefined) out.appearance = appearance;
  if (execution !== undefined) out.execution = execution;
  if (retry !== undefined) out.retry = retry;
  if (retryInterval !== undefined) out.retryInterval = retryInterval;
  if (refreshExpired !== undefined) out.refreshExpired = refreshExpired;
  if (size !== undefined) out.size = size;
  if (providerSize !== undefined) out.providerSize = providerSize;
  if (responseFieldName !== undefined) out.responseFieldName = responseFieldName;
  return out;
}
