// Cliente de `siteverify` (compatible con Turnstile): confirma un token de captcha contra el
// servidor. Patrón: gateway mínimo. Fallo cerrado: sin secreta, sin token o con el servidor caído
// no se acepta (503); la respuesta `success: true` es lo único que deja pasar.
import { AuthenticationError, UnavailableError } from "./errors.js";
import { assertSecureUrl, isRecord, requestJson, type HttpOptions } from "./http.js";

export interface CaptchaVerifyOptions extends HttpOptions {
  readonly siteverifyUrl: string;
  /** Secreta del sitio (viaja en el cuerpo; nunca se loguea). */
  readonly secret: string;
}

export interface CaptchaVerifyInput {
  readonly token: string | undefined;
  readonly remoteIp?: string | undefined;
}

export interface CaptchaResult {
  readonly success: true;
  readonly action?: string;
}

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
  const res = await requestJson(
    o.siteverifyUrl,
    {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        secret: o.secret,
        response: input.token,
        ...(input.remoteIp === undefined ? {} : { remoteip: input.remoteIp }),
      }),
    },
    o,
    "CAPTCHA_UNAVAILABLE",
  );
  if (res.status !== 200 || !isRecord(res.body) || res.body.success !== true) {
    throw new AuthenticationError("CAPTCHA_FAILED");
  }
  return {
    success: true,
    ...(typeof res.body.action === "string" ? { action: res.body.action } : {}),
  };
}
