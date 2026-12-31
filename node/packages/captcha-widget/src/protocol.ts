// Protocolo postMessage entre el widget (página del sitio) y el iframe aislado. Patrón: mensajes
// tipados con espacio de nombres + validación estricta en AMBOS extremos. Regla central: el origen
// confiable NUNCA sale del mensaje ni del hash de la URL. El widget solo acepta mensajes cuyo
// `origin` sea el del servidor de captcha y cuya `source` sea la ventana de SU iframe; el iframe solo
// acepta mensajes del origen del sitio que el servidor validó contra los hostnames del sitio.
import {
  parseAppearance,
  parseMode,
  parseProviderLanguage,
  parseSize,
  type Appearance,
  type ProviderLanguage,
  type WidgetMode,
  type WidgetSize,
} from "./options";
import { parseThemeMode, type ThemeMode } from "./theme";

export const NAMESPACE = "guardian-captcha";

export type FrameMessage =
  | {
      readonly ns: typeof NAMESPACE;
      readonly type: "token";
      readonly token: string;
      readonly expiresAt: number;
    }
  | { readonly ns: typeof NAMESPACE; readonly type: "error"; readonly code: string }
  | { readonly ns: typeof NAMESPACE; readonly type: "expired" }
  | { readonly ns: typeof NAMESPACE; readonly type: "resize"; readonly height: number }
  /** El iframe está listo para recibir `execute`/`refresh`. */
  | { readonly ns: typeof NAMESPACE; readonly type: "ready"; readonly mode?: WidgetMode }
  /** `needed`: el iframe requiere a la persona (casilla, respuesta, reintento) y debe verse. */
  | { readonly ns: typeof NAMESPACE; readonly type: "interactive"; readonly needed: boolean };

export type ParentMessage =
  | { readonly ns: typeof NAMESPACE; readonly type: "refresh" }
  | { readonly ns: typeof NAMESPACE; readonly type: "reset" }
  | { readonly ns: typeof NAMESPACE; readonly type: "execute" }
  /** El token venció y `refreshExpired` no es `auto`: el iframe ofrece verificar de nuevo. */
  | { readonly ns: typeof NAMESPACE; readonly type: "expired" }
  /** `setTheme` en la página: el iframe se repinta sin recargarse. */
  | { readonly ns: typeof NAMESPACE; readonly type: "theme"; readonly theme: ThemeMode };

const isObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Mensaje del iframe al widget, o `undefined` si no tiene la forma exacta esperada. */
export function parseFrameMessage(data: unknown): FrameMessage | undefined {
  if (!isObject(data) || data.ns !== NAMESPACE) return undefined;
  switch (data.type) {
    case "token":
      return typeof data.token === "string" &&
        data.token.length > 0 &&
        data.token.length <= 4096 &&
        typeof data.expiresAt === "number" &&
        Number.isFinite(data.expiresAt)
        ? { ns: NAMESPACE, type: "token", token: data.token, expiresAt: data.expiresAt }
        : undefined;
    case "error":
      return typeof data.code === "string" && /^[a-z0-9-]{1,40}$/.test(data.code)
        ? { ns: NAMESPACE, type: "error", code: data.code }
        : undefined;
    case "expired":
      return { ns: NAMESPACE, type: "expired" };
    case "resize":
      return typeof data.height === "number" && data.height >= 30 && data.height <= 500
        ? { ns: NAMESPACE, type: "resize", height: Math.round(data.height) }
        : undefined;
    case "ready": {
      const mode = parseMode(data.mode);
      return mode === undefined
        ? { ns: NAMESPACE, type: "ready" }
        : { ns: NAMESPACE, type: "ready", mode };
    }
    case "interactive":
      return typeof data.needed === "boolean"
        ? { ns: NAMESPACE, type: "interactive", needed: data.needed }
        : undefined;
    default:
      return undefined;
  }
}

/** Mensaje del widget al iframe, o `undefined`. */
export function parseParentMessage(data: unknown): ParentMessage | undefined {
  if (!isObject(data) || data.ns !== NAMESPACE) return undefined;
  if (data.type === "theme") {
    const theme = parseThemeMode(data.theme);
    return theme === undefined ? undefined : { ns: NAMESPACE, type: "theme", theme };
  }
  return data.type === "refresh" ||
    data.type === "reset" ||
    data.type === "execute" ||
    data.type === "expired"
    ? { ns: NAMESPACE, type: data.type }
    : undefined;
}

export interface MessageLike {
  readonly origin: string;
  readonly source: unknown;
  readonly data: unknown;
}

/** Origen y ventana emisora deben coincidir con los esperados; todo lo demás se ignora. */
export function isTrustedMessage(
  event: MessageLike,
  expectedOrigin: string,
  expectedSource: unknown,
): boolean {
  return (
    expectedOrigin !== "" &&
    expectedSource !== null &&
    expectedSource !== undefined &&
    event.origin === expectedOrigin &&
    event.source === expectedSource
  );
}

/** Origen (`esquema://host[:puerto]`) de una URL absoluta, o `undefined`. */
export function originOf(url: string): string | undefined {
  try {
    const { origin } = new URL(url);
    return origin === "null" ? undefined : origin;
  } catch {
    return undefined;
  }
}

// ------------------------------------------------------------ proveedor en la página host
// Protocolo de `providerRender: "host"` (el proveedor externo se dibuja en la página del sitio y no
// dentro del iframe). Los mensajes llevan el espacio de nombres en `type` y van SOLO entre el origen
// del captcha y el origen del sitio (nunca `*`). El `id` correlaciona pedido y respuesta.
export const PROVIDER_RENDER = `${NAMESPACE}:provider-render` as const;
export const PROVIDER_ACK = `${NAMESPACE}:provider-ack` as const;
export const PROVIDER_TOKEN = `${NAMESPACE}:provider-token` as const;
export const PROVIDER_ERROR = `${NAMESPACE}:provider-error` as const;

export const HOST_PROVIDERS = ["turnstile", "hcaptcha", "recaptcha"] as const;
export type HostProviderId = (typeof HOST_PROVIDERS)[number];

export const HOST_PROVIDER_ERRORS = [
  "provider-load-failed",
  "provider-error",
  "provider-expired",
] as const;
export type HostProviderError = (typeof HOST_PROVIDER_ERRORS)[number];

export interface ProviderRenderMessage {
  readonly type: typeof PROVIDER_RENDER;
  readonly id: string;
  readonly provider: HostProviderId;
  readonly siteKey: string;
  readonly scriptUrl: string;
  readonly action?: string;
  readonly cdata?: string;
  readonly appearance?: Appearance;
  readonly theme?: ThemeMode;
  readonly size?: WidgetSize;
  readonly language?: ProviderLanguage;
}

export type ProviderReplyMessage =
  | { readonly type: typeof PROVIDER_ACK; readonly id: string }
  | { readonly type: typeof PROVIDER_TOKEN; readonly id: string; readonly token: string }
  | { readonly type: typeof PROVIDER_ERROR; readonly id: string; readonly code: HostProviderError };

const MAX_TEXT = 2048;
const bounded = (v: unknown): v is string =>
  typeof v === "string" && v.length >= 1 && v.length <= MAX_TEXT;

/** Pedido del iframe para dibujar al proveedor en el host, o `undefined` si no tiene la forma exacta. */
export function parseProviderRender(data: unknown): ProviderRenderMessage | undefined {
  if (!isObject(data) || data.type !== PROVIDER_RENDER) return undefined;
  const { id, siteKey, scriptUrl, action, cdata } = data;
  const provider = HOST_PROVIDERS.find((p) => p === data.provider);
  if (!bounded(id) || !bounded(siteKey) || !bounded(scriptUrl) || provider === undefined) {
    return undefined;
  }
  if ((action !== undefined && !bounded(action)) || (cdata !== undefined && !bounded(cdata))) {
    return undefined;
  }
  const appearance = parseAppearance(data.appearance);
  // Listas cerradas: un valor desconocido se ignora, el pedido sigue siendo válido.
  const theme = parseThemeMode(data.theme);
  const size = parseSize(data.size);
  const language = parseProviderLanguage(data.language);
  return {
    type: PROVIDER_RENDER,
    id,
    provider,
    siteKey,
    scriptUrl,
    ...(action === undefined ? {} : { action }),
    ...(cdata === undefined ? {} : { cdata }),
    ...(appearance === undefined ? {} : { appearance }),
    ...(theme === undefined ? {} : { theme }),
    ...(size === undefined ? {} : { size }),
    ...(language === undefined ? {} : { language }),
  };
}

/** Respuesta del host al iframe, o `undefined`. */
export function parseProviderReply(data: unknown): ProviderReplyMessage | undefined {
  if (!isObject(data) || !bounded(data.id)) return undefined;
  const { id } = data;
  if (data.type === PROVIDER_ACK) return { type: PROVIDER_ACK, id };
  if (data.type === PROVIDER_TOKEN) {
    return bounded(data.token) ? { type: PROVIDER_TOKEN, id, token: data.token } : undefined;
  }
  if (data.type === PROVIDER_ERROR) {
    const code = HOST_PROVIDER_ERRORS.find((c) => c === data.code);
    return code === undefined ? undefined : { type: PROVIDER_ERROR, id, code };
  }
  return undefined;
}
