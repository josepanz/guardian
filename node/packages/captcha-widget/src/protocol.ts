// Protocolo postMessage entre el widget (página del sitio) y el iframe aislado. Patrón: mensajes
// tipados con espacio de nombres + validación estricta en AMBOS extremos. Regla central: el origen
// confiable NUNCA sale del mensaje ni del hash de la URL. El widget solo acepta mensajes cuyo
// `origin` sea el del servidor de captcha y cuya `source` sea la ventana de SU iframe; el iframe solo
// acepta mensajes del origen del sitio que el servidor validó contra los hostnames del sitio.
import { parseMode, type WidgetMode } from "./options";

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
  | { readonly ns: typeof NAMESPACE; readonly type: "expired" };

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
