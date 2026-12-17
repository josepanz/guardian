// Contrato del modo gateway. Patrón: adapter — cada proveedor (Turnstile, hCaptcha, reCAPTCHA)
// implementa `verify` detrás de la misma interfaz; el motor no conoce sus formatos.
import type { GatewayProviderId } from "../captcha.types";

/** Código de evento cuando el proveedor dijo `success` pero la respuesta no cumple lo esperado. */
export type GatewayFailure =
  | "gateway-hostname-mismatch"
  | "gateway-action-mismatch"
  | "gateway-cdata-mismatch"
  | "gateway-low-score";

/**
 * `unavailable` = el proveedor no respondió (timeout, red, 5xx, circuito abierto, respuesta ilegible).
 * `rejected` puede traer `code` si el proveedor aceptó pero la respuesta incumple las expectativas.
 */
export type GatewayVerdict =
  | { readonly status: "ok" }
  | { readonly status: "rejected"; readonly code?: GatewayFailure }
  | { readonly status: "unavailable" };

/** Lo que el servidor exige de la respuesta del proveedor (nada de esto sale del cliente). */
export interface GatewayExpectation {
  /** Host firmado en el desafío. */
  readonly host: string;
  /** Hostnames permitidos del sitio (patrones exactos o `*.dominio`). */
  readonly allowedHosts: readonly string[];
  /**
   * Hostname del propio servidor de captcha: el widget del proveedor corre en el iframe de guardian,
   * así que el proveedor suele informar ESE hostname y no el de la página que lo embebe.
   */
  readonly frameHost?: string | undefined;
  readonly action: string;
  /** Id del desafío (`cdata`). */
  readonly cdata: string;
  /** Puntaje mínimo (reCAPTCHA v3). */
  readonly minScore: number;
}

export interface GatewayVerifyInput {
  readonly secret: string;
  readonly response: string;
  readonly remoteIp?: string | undefined;
  readonly expect: GatewayExpectation;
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
