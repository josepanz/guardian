// API compatible con Turnstile: `render`, `reset`, `getResponse`, `remove`, `isExpired`, `execute`,
// `ready`. Patrón: adapter — traduce los parámetros de Turnstile (`sitekey`, `callback`,
// `error-callback`, `expired-callback`, `action`, `cData`, `theme`, `language`, `appearance`,
// `execution`, `retry`, `retry-interval`, `refresh-expired`, `size`, `response-field-name`, más
// `mode`) a `WidgetOptions`; cada opción se acepta en kebab-case (Turnstile) o camelCase y se valida
// en `options.ts`. Con `?compat=turnstile` el script expone además `window.turnstile`.
import { CaptchaWidget, type WidgetOptions } from "./controller";
import { COMPAT_MARKER } from "./host-provider";
import { parseUiOptions } from "./options";

export type RenderParams = Readonly<Record<string, unknown>>;

export interface CaptchaApiSurface {
  render(container: string | HTMLElement, params: RenderParams): string | undefined;
  reset(widgetId?: string): void;
  getResponse(widgetId?: string): string | undefined;
  remove(widgetId?: string): void;
  isExpired(widgetId?: string): boolean;
  execute(container?: string | HTMLElement, params?: RenderParams): void;
  ready(callback: () => void): void;
}

const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const fn1 = (v: unknown): ((a: string) => void) | undefined =>
  typeof v === "function" ? (v as (a: string) => void) : undefined;
const fn0 = (v: unknown): (() => void) | undefined =>
  typeof v === "function" ? (v as () => void) : undefined;

/** Valor de un parámetro en kebab-case (Turnstile) o camelCase. */
const param = (p: RenderParams, kebab: string, camel: string): unknown => p[kebab] ?? p[camel];

export function createApi(
  baseUrl: () => string | undefined,
  /** Nombre del campo oculto cuando el sitio no lo indica (`cf-turnstile-response` en modo compatible). */
  defaultFieldName = "guardian-captcha-response",
): CaptchaApiSurface {
  const widgets = new Map<string, CaptchaWidget>();
  let last: string | undefined;
  let seq = 0;

  const resolve = (id: string | undefined): CaptchaWidget | undefined =>
    widgets.get(id ?? last ?? "");

  const api: CaptchaApiSurface = {
    render(container, params) {
      const target =
        typeof container === "string" ? document.querySelector<HTMLElement>(container) : container;
      const sitekey = str(params.sitekey);
      const base = str(params.baseUrl) ?? baseUrl();
      if (target === null || sitekey === undefined || base === undefined) return undefined;
      const callback = fn1(params.callback);
      const onError = fn1(params["error-callback"]);
      const onExpired = fn0(params["expired-callback"]);
      const action = str(params.action);
      const locale = str(params.language) ?? str(params.locale);
      const theme = params.theme;
      const cData = str(params.cData) ?? str(params.cdata);
      const ui = parseUiOptions({
        mode: params.mode,
        appearance: params.appearance,
        execution: params.execution,
        retry: params.retry,
        retryInterval: param(params, "retry-interval", "retryInterval"),
        refreshExpired: param(params, "refresh-expired", "refreshExpired"),
        size: params.size,
        responseFieldName: param(params, "response-field-name", "responseFieldName"),
      });
      const opts: WidgetOptions = {
        sitekey,
        baseUrl: base,
        responseFieldName: defaultFieldName,
        ...ui,
        ...(cData === undefined ? {} : { cData }),
        ...(action === undefined ? {} : { action }),
        ...(locale === undefined ? {} : { locale }),
        ...(theme === "light" || theme === "dark" || theme === "auto" ? { theme } : {}),
        ...(callback === undefined ? {} : { callback }),
        ...(onError === undefined ? {} : { onError }),
        ...(onExpired === undefined ? {} : { onExpired }),
      };
      seq += 1;
      const id = `gdn-${String(seq)}`;
      widgets.set(id, new CaptchaWidget(target, opts));
      last = id;
      return id;
    },
    reset: (id) => {
      resolve(id)?.reset();
    },
    getResponse: (id) => resolve(id)?.getResponse(),
    remove(id) {
      const key = id ?? last ?? "";
      widgets.get(key)?.remove();
      widgets.delete(key);
    },
    isExpired: (id) => resolve(id)?.isExpired() ?? false,
    execute(container, params) {
      // Con parámetros: renderiza (y, si el widget es `execution: execute`, arranca). Sin ellos:
      // arranca el widget indicado (id, contenedor o selector) o el último.
      if (container !== undefined && params !== undefined) {
        const id = this.render(container, params);
        if (id !== undefined && widgets.get(id) !== undefined && params.execution === "execute") {
          widgets.get(id)?.execute();
        }
        return;
      }
      const byId = typeof container === "string" ? widgets.get(container) : undefined;
      (byId ?? resolve(undefined))?.execute();
    },
    ready(callback) {
      callback();
    },
  };
  // Marca no enumerable: permite distinguirla del proveedor real en `providerRender: "host"`.
  Object.defineProperty(api, COMPAT_MARKER, { value: true });
  return api;
}
