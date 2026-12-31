// Web component `<guardian-captcha sitekey="…" base-url="https://auth.example.com">`. Patrón: custom
// element de DOM claro que envuelve a `CaptchaWidget`. Integra con formularios agregando un
// `<input type="hidden">` con el token (`guardian-captcha-response`, y `cf-turnstile-response` en
// modo compatible) y emite eventos `gdn-captcha-token`, `gdn-captcha-error` y `gdn-captcha-expired`.
import { CaptchaWidget, type WidgetOptions } from "./controller";
import { parseFieldName, parseUiOptions } from "./options";
import { parseThemeMode, parseThemeTokens, type ThemeMode } from "./theme";

export const ELEMENT_NAME = "guardian-captcha";

export class GuardianCaptchaElement extends HTMLElement {
  static readonly observedAttributes = [
    "sitekey",
    "base-url",
    "action",
    "cdata",
    "locale",
    "theme",
    "primary",
    "radius",
    "mode",
    "appearance",
    "execution",
    "retry",
    "retry-interval",
    "refresh-expired",
    "size",
    "provider-size",
    "response-field-name",
  ];
  /** Último `setTheme`; manda hasta que cambie el atributo `theme`. */
  private themeOverride: ThemeMode | undefined;
  private widget: CaptchaWidget | undefined;
  private readonly field = document.createElement("input");

  constructor() {
    super();
    this.field.type = "hidden";
    this.field.name = "guardian-captcha-response";
  }

  connectedCallback(): void {
    this.append(this.field);
    this.mount();
  }

  disconnectedCallback(): void {
    this.widget?.remove();
    this.widget = undefined;
  }

  attributeChangedCallback(name?: string): void {
    if (name === "theme") this.themeOverride = undefined;
    if (this.isConnected) this.mount();
  }

  private mount(): void {
    this.widget?.remove();
    this.widget = undefined;
    const sitekey = this.getAttribute("sitekey");
    const baseUrl = this.getAttribute("base-url") ?? defaultBaseUrl();
    if (sitekey === null || baseUrl === undefined) return;
    const action = this.getAttribute("action");
    const locale = this.getAttribute("locale");
    const cData = this.getAttribute("cdata") ?? this.getAttribute("data-cdata");
    // Tokens de tema validados (valores fuera de forma se descartan; ver theme.ts).
    const tokens = parseThemeTokens({
      theme: this.themeOverride ?? this.getAttribute("theme"),
      primary: this.getAttribute("primary"),
      radius: this.getAttribute("radius"),
    });
    // Opciones de UI: cada una validada contra su conjunto cerrado (lo inválido se descarta).
    const ui = parseUiOptions({
      mode: this.getAttribute("mode"),
      appearance: this.getAttribute("appearance"),
      execution: this.getAttribute("execution"),
      retry: this.getAttribute("retry"),
      retryInterval: this.getAttribute("retry-interval"),
      refreshExpired: this.getAttribute("refresh-expired"),
      size: this.getAttribute("size"),
      providerSize: this.getAttribute("provider-size"),
    });
    this.field.name =
      parseFieldName(this.getAttribute("response-field-name")) ?? "guardian-captcha-response";
    const opts: WidgetOptions = {
      sitekey,
      baseUrl,
      ...ui,
      ...(action === null ? {} : { action }),
      ...(locale === null ? {} : { locale }),
      ...(cData === null ? {} : { cData }),
      ...tokens,
      callback: (token) => {
        this.field.value = token;
        this.dispatchEvent(
          new CustomEvent("gdn-captcha-token", { detail: { token }, bubbles: true }),
        );
      },
      onError: (code) => {
        this.dispatchEvent(
          new CustomEvent("gdn-captcha-error", { detail: { code }, bubbles: true }),
        );
      },
      onExpired: () => {
        this.field.value = "";
        this.dispatchEvent(new CustomEvent("gdn-captcha-expired", { bubbles: true }));
      },
    };
    this.widget = new CaptchaWidget(this, opts);
  }

  get value(): string {
    return this.widget?.getResponse() ?? "";
  }

  reset(): void {
    this.field.value = "";
    this.widget?.reset();
  }

  /** Cambia el tema sin volver a montar el widget (ver `CaptchaWidget.setTheme`). */
  setTheme(theme: ThemeMode): void {
    const next = parseThemeMode(theme);
    if (next === undefined) return;
    this.themeOverride = next;
    this.widget?.setTheme(next);
  }

  /** Arranca la verificación (atributo `execution="execute"`). */
  execute(): void {
    this.widget?.execute();
  }

  isExpired(): boolean {
    return this.widget?.isExpired() ?? false;
  }
}

let scriptBase: string | undefined;
/** Origen del servidor desde el que se cargó `api.js` (lo fija el bundle IIFE). */
export function setDefaultBaseUrl(url: string | undefined): void {
  scriptBase = url;
}
function defaultBaseUrl(): string | undefined {
  return scriptBase;
}

export function defineGuardianCaptcha(): void {
  if (typeof customElements !== "undefined" && customElements.get(ELEMENT_NAME) === undefined) {
    customElements.define(ELEMENT_NAME, GuardianCaptchaElement);
  }
}
