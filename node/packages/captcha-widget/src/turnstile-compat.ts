// API compatible con Turnstile: `render`, `reset`, `getResponse`, `remove`, `isExpired`, `execute`,
// `ready`. Patrón: adapter — traduce los parámetros de Turnstile (`sitekey`, `callback`,
// `error-callback`, `expired-callback`, `action`, `theme`, `language`) a `WidgetOptions`. Con
// `?compat=turnstile` el script expone además `window.turnstile`.
import { CaptchaWidget, type WidgetOptions } from "./controller";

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

export function createApi(baseUrl: () => string | undefined): CaptchaApiSurface {
  const widgets = new Map<string, CaptchaWidget>();
  let last: string | undefined;
  let seq = 0;

  const resolve = (id: string | undefined): CaptchaWidget | undefined =>
    widgets.get(id ?? last ?? "");

  return {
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
      const opts: WidgetOptions = {
        sitekey,
        baseUrl: base,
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
      if (container !== undefined && params !== undefined) this.render(container, params);
    },
    ready(callback) {
      callback();
    },
  };
}
