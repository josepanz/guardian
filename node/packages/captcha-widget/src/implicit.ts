// Render implícito: traduce los `data-*` del contenedor a los parámetros de `render`. Patrón: función
// pura sobre el nodo y la ventana. Las funciones se indican POR NOMBRE (`data-callback="onToken"`),
// como en Turnstile: el nombre se valida y la función se busca al momento de llamarla (puede definirse
// después de cargar `api.js`). Nunca se evalúa texto.
import type { RenderParams } from "./turnstile-compat";

const GLOBAL_NAME = /^[A-Za-z_$][\w$]*$/;

/** Llama a `window[name]` si el nombre es válido y es una función. */
export function callGlobal(win: Window, name: string, ...args: readonly unknown[]): void {
  if (!GLOBAL_NAME.test(name)) return;
  const fn = (win as unknown as Record<string, unknown>)[name];
  if (typeof fn === "function") (fn as (...a: readonly unknown[]) => void)(...args);
}

const byName = (
  win: Window,
  name: string | undefined,
): ((...args: readonly unknown[]) => void) | undefined =>
  name === undefined || !GLOBAL_NAME.test(name)
    ? undefined
    : (...args) => {
        callGlobal(win, name, ...args);
      };

/** Parámetros de `render` de un contenedor, o `undefined` si no tiene `data-sitekey`. */
export function implicitParams(node: HTMLElement, win: Window): RenderParams | undefined {
  const d = node.dataset;
  if (d.sitekey === undefined) return undefined;
  return {
    sitekey: d.sitekey,
    action: d.action,
    cData: d.cdata,
    mode: d.mode,
    appearance: d.appearance,
    execution: d.execution,
    retry: d.retry,
    "retry-interval": d.retryInterval,
    "refresh-expired": d.refreshExpired,
    size: d.size,
    "provider-size": d.providerSize,
    theme: d.theme,
    "response-field-name": d.responseFieldName,
    callback: byName(win, d.callback),
    "error-callback": byName(win, d.errorCallback),
    "expired-callback": byName(win, d.expiredCallback),
  };
}
