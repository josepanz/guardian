// Contrato del modo gateway. Patrón: adapter — cada proveedor (Turnstile, hCaptcha, reCAPTCHA)
// implementa `verify` detrás de la misma interfaz; el motor no conoce sus formatos.
import type { GatewayProviderId } from "../captcha.types";

/** `unavailable` = el proveedor no respondió (timeout, red, 5xx, circuito abierto, respuesta ilegible). */
export type GatewayVerdict =
  { readonly status: "ok" } | { readonly status: "rejected" } | { readonly status: "unavailable" };

export interface GatewayVerifyInput {
  readonly secret: string;
  readonly response: string;
  readonly remoteIp?: string | undefined;
}

export interface GatewayAdapter {
  readonly provider: GatewayProviderId;
  verify(input: GatewayVerifyInput): Promise<GatewayVerdict>;
}

/** Script y dominios que la interfaz hospedada necesita cargar para dibujar el widget del proveedor. */
export interface GatewayFrontEnd {
  readonly scriptUrl: string;
  readonly origins: readonly string[];
}

export const GATEWAY_FRONT_END: Readonly<Record<GatewayProviderId, GatewayFrontEnd>> = {
  turnstile: {
    scriptUrl: "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
    origins: ["https://challenges.cloudflare.com"],
  },
  hcaptcha: {
    scriptUrl: "https://js.hcaptcha.com/1/api.js?render=explicit",
    origins: ["https://js.hcaptcha.com", "https://*.hcaptcha.com", "https://hcaptcha.com"],
  },
  recaptcha: {
    scriptUrl: "https://www.google.com/recaptcha/api.js?render=explicit",
    origins: ["https://www.google.com", "https://www.gstatic.com"],
  },
};
