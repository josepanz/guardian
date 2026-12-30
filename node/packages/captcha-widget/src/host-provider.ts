// Proveedor externo dibujado en la página del sitio (`providerRender: "host"`). Patrón: cargador
// idempotente por proveedor + adaptador de `render`. Reglas:
//  - solo se cargan los scripts de una lista cerrada (nunca una URL arbitraria del mensaje);
//  - el script se carga UNA vez por ventana;
//  - no se pisa un global previo: si `window.turnstile` es el modo compatible de ESTE widget, se
//    aparta mientras carga el proveedor real y se restaura; si ya es el proveedor, se reutiliza.
import type { HostProviderError, HostProviderId, ProviderRenderMessage } from "./protocol";
import type { Appearance } from "./options";

/** Marca de las superficies compatibles creadas por `createApi` (no son el proveedor real). */
export const COMPAT_MARKER = "__guardianCaptcha";

export const PROVIDER_SCRIPT_TIMEOUT_MS = 15_000;

const PROVIDERS: Readonly<
  Record<HostProviderId, { readonly script: string; readonly global: string }>
> = {
  turnstile: {
    script: "https://challenges.cloudflare.com/turnstile/v0/api.js",
    global: "turnstile",
  },
  hcaptcha: { script: "https://js.hcaptcha.com/1/api.js", global: "hcaptcha" },
  recaptcha: { script: "https://www.google.com/recaptcha/api.js", global: "grecaptcha" },
};

interface ProviderLib {
  render: (node: HTMLElement, options: Record<string, unknown>) => unknown;
  remove?: (id: unknown) => void;
  reset?: (id: unknown) => void;
  ready?: (callback: () => void) => void;
}

const isProviderLib = (v: unknown): v is ProviderLib =>
  typeof v === "object" &&
  v !== null &&
  typeof (v as { render?: unknown }).render === "function" &&
  (v as Record<string, unknown>)[COMPAT_MARKER] !== true;

/** ¿La URL del pedido es el script oficial de ese proveedor? */
export function isKnownScript(provider: HostProviderId, scriptUrl: string): boolean {
  try {
    const url = new URL(scriptUrl);
    return `${url.origin}${url.pathname}` === PROVIDERS[provider].script;
  } catch {
    return false;
  }
}

/**
 * `src` del script, armado SOLO con la constante del proveedor: la URL que llega por `postMessage`
 * se valida con `isKnownScript` pero nunca se usa tal cual (su query no viaja al `<script>`).
 */
export function trustedScriptSrc(provider: HostProviderId): string {
  return `${PROVIDERS[provider].script}?render=explicit`;
}

const loads = new WeakMap<Window, Map<HostProviderId, Promise<ProviderLib>>>();

function loadScript(
  provider: HostProviderId,
  win: Window,
  timeoutMs: number,
): Promise<ProviderLib> {
  const name = PROVIDERS[provider].global;
  const globals = win as unknown as Record<string, unknown>;
  const previous = globals[name];
  return new Promise((resolve, reject) => {
    const script = win.document.createElement("script");
    let settled = false;
    const finish = (lib: unknown): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Se restaura lo que había (el modo compatible del widget, por ejemplo).
      if (previous !== undefined) globals[name] = previous;
      if (isProviderLib(lib)) {
        resolve(lib);
        return;
      }
      script.remove();
      reject(new Error("provider-load-failed"));
    };
    const timer = setTimeout(() => {
      finish(undefined);
    }, timeoutMs);
    // El proveedor no se instala si ya ve un global con su nombre: se aparta mientras carga.
    if (previous !== undefined) Reflect.deleteProperty(win, name);
    script.src = trustedScriptSrc(provider);
    script.async = true;
    script.onload = (): void => {
      finish(globals[name]);
    };
    script.onerror = (): void => {
      finish(undefined);
    };
    win.document.head.append(script);
  });
}

function load(provider: HostProviderId, win: Window, timeoutMs: number): Promise<ProviderLib> {
  // La página ya cargó el proveedor por su cuenta: se usa el suyo, sin tocar nada.
  const present = (win as unknown as Record<string, unknown>)[PROVIDERS[provider].global];
  if (isProviderLib(present)) return Promise.resolve(present);
  let byProvider = loads.get(win);
  if (byProvider === undefined) {
    byProvider = new Map();
    loads.set(win, byProvider);
  }
  let pending = byProvider.get(provider);
  if (pending === undefined) {
    pending = loadScript(provider, win, timeoutMs);
    byProvider.set(provider, pending);
    // Un fallo no queda cacheado: el próximo pedido vuelve a intentar.
    const map = byProvider;
    pending.catch(() => {
      map.delete(provider);
    });
  }
  return pending;
}

export interface HostProviderHandle {
  /** Quita el widget del proveedor y su contenedor; después no llega ningún aviso más. */
  remove(): void;
}

export interface HostProviderCallbacks {
  readonly onToken: (token: string) => void;
  readonly onError: (code: HostProviderError) => void;
}

/** Dibuja al proveedor dentro de `slot` (ya insertado en la página). Avisa una sola vez. */
export function renderHostProvider(
  slot: HTMLElement,
  request: ProviderRenderMessage,
  appearance: Appearance | undefined,
  callbacks: HostProviderCallbacks,
  env: { readonly win?: Window; readonly timeoutMs?: number } = {},
): HostProviderHandle {
  const win = env.win ?? window;
  const { provider, siteKey, scriptUrl, action, cdata } = request;
  let removed = false;
  let settled = false;
  let lib: ProviderLib | undefined;
  let widgetId: unknown;
  const fail = (code: HostProviderError): void => {
    if (removed || settled) return;
    settled = true;
    callbacks.onError(code);
  };
  const draw = (ready: ProviderLib): void => {
    if (removed) return;
    lib = ready;
    try {
      widgetId = ready.render(slot, {
        sitekey: siteKey,
        // `action`, `cData` y `appearance` solo los usa Turnstile.
        ...(provider === "turnstile" && action !== undefined ? { action } : {}),
        ...(provider === "turnstile" && cdata !== undefined ? { cData: cdata } : {}),
        ...(provider === "turnstile" && appearance !== undefined ? { appearance } : {}),
        callback: (token: string): void => {
          if (removed || settled) return;
          settled = true;
          callbacks.onToken(token);
        },
        "error-callback": (): void => {
          fail("provider-error");
        },
        "expired-callback": (): void => {
          fail("provider-expired");
        },
      });
    } catch {
      fail("provider-error");
    }
  };
  if (!isKnownScript(provider, scriptUrl)) {
    queueMicrotask(() => {
      fail("provider-load-failed");
    });
  } else {
    load(provider, win, env.timeoutMs ?? PROVIDER_SCRIPT_TIMEOUT_MS).then(
      (ready) => {
        // reCAPTCHA termina de inicializarse después del `onload` de su script.
        if (provider === "recaptcha" && ready.ready !== undefined) {
          ready.ready(() => {
            draw(ready);
          });
        } else draw(ready);
      },
      () => {
        fail("provider-load-failed");
      },
    );
  }
  return {
    remove(): void {
      if (removed) return;
      removed = true;
      if (lib !== undefined && widgetId !== undefined) {
        try {
          if (lib.remove !== undefined) lib.remove(widgetId);
          else lib.reset?.(widgetId);
        } catch {
          // el proveedor ya no lo tiene: alcanza con sacar el contenedor
        }
      }
      slot.remove();
    },
  };
}
