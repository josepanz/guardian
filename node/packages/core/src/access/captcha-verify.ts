// Cliente de `siteverify` (compatible con Turnstile): confirma un token de captcha contra el
// servidor. Patrón: gateway mínimo. Fallo cerrado: sin secreta, sin token o con el servidor caído
// no se acepta (503); la respuesta `success: true` (y la acción y el host, si se exigen) es lo único
// que deja pasar. `failMode: "open"` cambia solo lo que pasa cuando el servidor NO responde.
import { randomUUID } from "node:crypto";
import { AuthenticationError, UnavailableError } from "./errors.js";
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type HeadersInput,
  type HttpOptions,
  type JsonResponse,
} from "./http.js";

/** `closed` (default): sin respuesta del servidor de captcha no pasa nada; `open`: pasa. */
export type CaptchaFailMode = "closed" | "open";

export interface CaptchaVerifyOptions extends HttpOptions {
  readonly siteverifyUrl: string;
  /** Secreta del sitio (viaja en el cuerpo; nunca se loguea). */
  readonly secret: string;
  /** Acción que debe traer el token. */
  readonly expectedAction?: string | undefined;
  /** Hostnames aceptados: exactos o `*.dominio` (nunca el apex). Lista vacía = ninguno. */
  readonly hostnames?: readonly string[] | undefined;
  /** Solo rige ante error de red, 5xx o timeout; un token inválido o ausente siempre se rechaza. */
  readonly failMode?: CaptchaFailMode | undefined;
  /**
   * Cabeceras de la credencial de un API Client con el scope `captcha:forward-client-origin`. Con
   * ellas se informa la IP y el User-Agent del cliente final en `x-guardian-client-*`.
   */
  readonly clientCredential?: HeadersInput | undefined;
  /** Envía el User-Agent del cliente final como `remoteua` (requiere guardian 1.13.0 o posterior). */
  readonly forwardUserAgent?: boolean | undefined;
  /** Aviso de un pase por `failMode: "open"` (default: una línea JSON en stderr). */
  readonly onFailOpen?: (() => void) | undefined;
}

export interface CaptchaVerifyInput {
  readonly token: string | undefined;
  readonly remoteIp?: string | undefined;
  /** User-Agent del cliente final. */
  readonly userAgent?: string | undefined;
  /**
   * `idempotency_key` de esta verificación (default: un UUID nuevo). Repetir la clave devuelve el
   * mismo éxito para el mismo token: NUNCA tomarla de un dato que controle el cliente final.
   */
  readonly idempotencyKey?: string | undefined;
}

export interface CaptchaResult {
  readonly success: true;
  readonly action?: string;
  readonly hostname?: string;
  readonly cdata?: string;
  /** Pasó sin verificar porque el servidor no respondió y `failMode` es `open`. */
  readonly failOpen?: true;
}

function hostnameAllowed(host: string, patterns: readonly string[]): boolean {
  const h = host.toLowerCase();
  return patterns.some((raw) => {
    const p = raw.trim().toLowerCase();
    if (p.startsWith("*.")) return h.endsWith(p.slice(1)) && h.length > p.length - 1;
    return h === p;
  });
}

const defaultFailOpen = (): void => {
  process.stderr.write(
    `${JSON.stringify({ source: "guardian", event: "fail-open", check: "captcha" })}\n`,
  );
};

/** Lanza `AuthenticationError("CAPTCHA_FAILED")` si no es válido y `UnavailableError` si no responde. */
export async function verifyCaptchaSiteverify(
  o: CaptchaVerifyOptions,
  input: CaptchaVerifyInput,
): Promise<CaptchaResult> {
  assertSecureUrl(o.siteverifyUrl, o.allowInsecureHttp);
  if (o.secret === "") throw new UnavailableError("CAPTCHA_NOT_CONFIGURED");
  if (input.token === undefined || input.token === "" || input.token.length > 4096) {
    throw new AuthenticationError("CAPTCHA_MISSING");
  }
  const ua = input.userAgent === "" ? undefined : input.userAgent?.slice(0, 512);
  const credential =
    o.clientCredential === undefined
      ? {}
      : {
          ...(await resolveHeaders(o.clientCredential)),
          ...(input.remoteIp === undefined ? {} : { "x-guardian-client-ip": input.remoteIp }),
          ...(ua === undefined ? {} : { "x-guardian-client-user-agent": ua }),
        };
  let res: JsonResponse;
  try {
    res = await requestJson(
      o.siteverifyUrl,
      {
        method: "POST",
        headers: { ...credential, "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({
          secret: o.secret,
          response: input.token,
          ...(input.remoteIp === undefined ? {} : { remoteip: input.remoteIp }),
          ...(o.forwardUserAgent === true && ua !== undefined ? { remoteua: ua } : {}),
          idempotency_key: (input.idempotencyKey ?? randomUUID()).slice(0, 256),
        }),
      },
      o,
      "CAPTCHA_UNAVAILABLE",
    );
  } catch (e) {
    if (o.failMode !== "open" || !(e instanceof UnavailableError)) throw e;
    (o.onFailOpen ?? defaultFailOpen)();
    return { success: true, failOpen: true };
  }
  const body = res.status === 200 && isRecord(res.body) ? res.body : undefined;
  if (body?.success !== true) throw new AuthenticationError("CAPTCHA_FAILED");
  const { action, hostname, cdata } = body;
  if (o.expectedAction !== undefined && action !== o.expectedAction) {
    throw new AuthenticationError("CAPTCHA_FAILED");
  }
  if (
    o.hostnames !== undefined &&
    (typeof hostname !== "string" || !hostnameAllowed(hostname, o.hostnames))
  ) {
    throw new AuthenticationError("CAPTCHA_FAILED");
  }
  return {
    success: true,
    ...(typeof action === "string" ? { action } : {}),
    ...(typeof hostname === "string" ? { hostname } : {}),
    ...(typeof cdata === "string" && cdata !== "" ? { cdata } : {}),
  };
}
