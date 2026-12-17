// Modo gateway en el iframe: carga y dibuja el widget del proveedor externo (Turnstile, hCaptcha o
// reCAPTCHA) y entrega su token. Si el script no carga, el proveedor da error, vence el token o no
// responde a tiempo, informa el MOTIVO (`providerFailed`) junto con `unavailable: true` (que ya
// entendían los servidores anteriores): el servidor decide si el sitio permite el failover local.
// Convención: se renderiza con `action` fija (la que manda el servidor, `guardian-captcha`) y
// `cData` = id del desafío; el servidor las exige si el proveedor las devuelve. Nunca se registra el token.
export const PROVIDER_FAILURES = [
  "turnstile-load-failed",
  "hcaptcha-load-failed",
  "recaptcha-load-failed",
  "provider-error",
  "provider-expired",
  "host-unavailable",
] as const;
export type ProviderFailure = (typeof PROVIDER_FAILURES)[number];

export type GatewayAnswer =
  | { readonly token: string }
  | { readonly unavailable: true; readonly providerFailed: ProviderFailure };

export interface ProviderParams {
  readonly provider: string;
  readonly siteKey: string;
  readonly scriptUrl: string;
  readonly action?: string;
  readonly cdata?: string;
}

/** Si el script del proveedor no termina de cargar en este tiempo, se da por no disponible. */
export const PROVIDER_LOAD_TIMEOUT_MS = 15_000;

const LOAD_FAILED: Readonly<Record<string, ProviderFailure>> = {
  turnstile: "turnstile-load-failed",
  hcaptcha: "hcaptcha-load-failed",
  recaptcha: "recaptcha-load-failed",
};

type Render = (node: HTMLElement, options: Record<string, unknown>) => unknown;

const failed = (reason: ProviderFailure): GatewayAnswer => ({
  unavailable: true,
  providerFailed: reason,
});

export function runProvider(
  slot: HTMLElement,
  params: ProviderParams,
  env: { readonly doc?: Document; readonly win?: Window; readonly timeoutMs?: number } = {},
): Promise<GatewayAnswer> {
  const doc = env.doc ?? document;
  const win = env.win ?? window;
  const { provider, siteKey, scriptUrl, action, cdata } = params;
  return new Promise((resolve) => {
    let settled = false;
    const done = (answer: GatewayAnswer): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(answer);
    };
    const timer = setTimeout(() => {
      done(failed("host-unavailable"));
    }, env.timeoutMs ?? PROVIDER_LOAD_TIMEOUT_MS);
    const script = doc.createElement("script");
    script.src = scriptUrl;
    script.async = true;
    script.onerror = (): void => {
      done(failed(LOAD_FAILED[provider] ?? "provider-error"));
    };
    script.onload = (): void => {
      // Cargó: a partir de acá la persona puede tardar lo que necesite en resolver al proveedor.
      clearTimeout(timer);
      const lib = (win as unknown as Record<string, unknown>)[
        provider === "recaptcha" ? "grecaptcha" : provider
      ];
      const render = (lib as { render?: Render } | undefined)?.render;
      if (render === undefined) {
        done(failed("provider-error"));
        return;
      }
      try {
        render.call(lib, slot, {
          sitekey: siteKey,
          // `action` y `cData` solo los usa Turnstile; los otros proveedores los ignoran.
          ...(provider === "turnstile" && action !== undefined ? { action } : {}),
          ...(provider === "turnstile" && cdata !== undefined ? { cData: cdata } : {}),
          callback: (token: string): void => {
            done({ token });
          },
          "error-callback": (): void => {
            done(failed("provider-error"));
          },
          "expired-callback": (): void => {
            done(failed("provider-expired"));
          },
        });
      } catch {
        done(failed("provider-error"));
      }
    };
    doc.head.append(script);
  });
}

/** Parámetros del desafío `gateway` validados (`undefined` si falta o no es texto lo imprescindible). */
export function providerParamsOf(
  params: Readonly<Record<string, unknown>>,
): ProviderParams | undefined {
  const { provider, siteKey, scriptUrl, action, cdata } = params;
  if (
    typeof provider !== "string" ||
    typeof siteKey !== "string" ||
    typeof scriptUrl !== "string"
  ) {
    return undefined;
  }
  return {
    provider,
    siteKey,
    scriptUrl,
    ...(typeof action === "string" ? { action } : {}),
    ...(typeof cdata === "string" ? { cdata } : {}),
  };
}

export { failed as providerFailure };
