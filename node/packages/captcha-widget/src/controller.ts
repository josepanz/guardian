// Controlador del widget en la página del sitio. Patrón: fachada sobre un iframe aislado.
//  - El iframe apunta al servidor de captcha y recibe el origen de la página por query (el servidor
//    lo valida contra los hostnames del sitio; el hash de la URL no interviene).
//  - Solo se aceptan mensajes del origen del servidor y de la ventana de ESTE iframe (`isTrustedMessage`).
//  - El token se renueva solo antes de vencer (`refreshBeforeSeconds`).
import { parseThemeTokens, themeQuery } from "./theme";
import {
  isTrustedMessage,
  NAMESPACE,
  originOf,
  parseFrameMessage,
  type ParentMessage,
} from "./protocol";

export interface WidgetOptions {
  readonly sitekey: string;
  /** Origen del servidor de captcha (por ejemplo `https://auth.example.com`). */
  readonly baseUrl: string;
  readonly action?: string;
  readonly locale?: string;
  readonly theme?: "light" | "dark" | "auto";
  /** Color principal `#RRGGBB` (token de branding `primary`); valores inválidos se ignoran. */
  readonly primary?: string;
  /** Radio de borde en px, entero de 0 a 24; valores inválidos se ignoran. */
  readonly radius?: number;
  /** Segundos antes del vencimiento en los que se pide un token nuevo. */
  readonly refreshBeforeSeconds?: number;
  readonly callback?: (token: string) => void;
  readonly onError?: (code: string) => void;
  readonly onExpired?: () => void;
}

export class CaptchaWidget {
  private readonly iframe: HTMLIFrameElement;
  private readonly frameOrigin: string;
  private token: string | undefined;
  private expiresAt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private removed = false;
  private readonly listener: (e: MessageEvent<unknown>) => void;

  constructor(
    container: HTMLElement,
    private readonly opts: WidgetOptions,
    private readonly now: () => number = Date.now,
  ) {
    const origin = originOf(opts.baseUrl);
    if (origin === undefined) throw new Error("baseUrl inválida");
    this.frameOrigin = origin;
    const src = new URL("/captcha/v1/frame", origin);
    src.searchParams.set("sitekey", opts.sitekey);
    src.searchParams.set("origin", window.location.origin);
    if (opts.action !== undefined) src.searchParams.set("action", opts.action);
    if (opts.locale !== undefined) src.searchParams.set("locale", opts.locale);
    for (const [name, value] of themeQuery(parseThemeTokens(opts)))
      src.searchParams.set(name, value);
    const iframe = document.createElement("iframe");
    iframe.src = src.toString();
    iframe.title = "captcha";
    iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("scrolling", "no");
    iframe.style.setProperty("border", "0");
    iframe.style.setProperty("width", "320px");
    iframe.style.setProperty("height", "70px");
    container.append(iframe);
    this.iframe = iframe;
    this.listener = (e) => {
      this.onMessage(e);
    };
    window.addEventListener("message", this.listener);
  }

  private onMessage(e: MessageEvent<unknown>): void {
    if (this.removed || !isTrustedMessage(e, this.frameOrigin, this.iframe.contentWindow)) return;
    const msg = parseFrameMessage(e.data);
    if (msg === undefined) return;
    switch (msg.type) {
      case "token":
        this.token = msg.token;
        this.expiresAt = msg.expiresAt * 1000;
        this.opts.callback?.(msg.token);
        this.scheduleRenewal();
        break;
      case "error":
        this.opts.onError?.(msg.code);
        break;
      case "expired":
        this.expire();
        break;
      case "resize":
        this.iframe.style.setProperty("height", `${String(msg.height)}px`);
        break;
    }
  }

  private scheduleRenewal(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    const lead = (this.opts.refreshBeforeSeconds ?? 30) * 1000;
    const delay = Math.max(1000, this.expiresAt - this.now() - lead);
    this.timer = setTimeout(() => {
      this.post({ ns: NAMESPACE, type: "refresh" });
    }, delay);
  }

  private expire(): void {
    this.token = undefined;
    this.opts.onExpired?.();
  }

  private post(msg: ParentMessage): void {
    this.iframe.contentWindow?.postMessage(msg, this.frameOrigin);
  }

  getResponse(): string | undefined {
    return this.token !== undefined && this.now() < this.expiresAt ? this.token : undefined;
  }

  isExpired(): boolean {
    return this.token !== undefined && this.now() >= this.expiresAt;
  }

  reset(): void {
    this.token = undefined;
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.post({ ns: NAMESPACE, type: "reset" });
  }

  remove(): void {
    this.removed = true;
    if (this.timer !== undefined) clearTimeout(this.timer);
    window.removeEventListener("message", this.listener);
    this.iframe.remove();
  }
}
