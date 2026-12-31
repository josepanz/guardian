// Controlador del widget en la página del sitio. Patrón: fachada sobre un iframe aislado.
//  - El iframe apunta al servidor de captcha y recibe el origen de la página por query (el servidor
//    lo valida contra los hostnames del sitio; el hash de la URL no interviene).
//  - Solo se aceptan mensajes del origen del servidor y de la ventana de ESTE iframe (`isTrustedMessage`).
//  - Opciones de UI (todas validadas en `options.ts`):
//      mode        managed | non_interactive | invisible (invisible no muestra UI salvo que haga falta a la persona)
//      appearance  always | execute | interaction-only (cuándo se ve el iframe)
//      execution   render (arranca al montar) | execute (espera `execute()`)
//      retry / retryInterval   reintento automático tras un error (máx. 5 seguidos)
//      refreshExpired          auto (renueva antes de vencer) | manual (ofrece verificar de nuevo) | never
//      size / responseFieldName / theme / primary / radius
//      providerSize            tamaño del proveedor externo en la página host
//    `setTheme` cambia el tema en caliente; `theme`, `providerSize` y `locale` llegan al proveedor
//    dibujado en esta página.
//  - `cData` viaja al servidor y `siteverify` lo devuelve (auth-server 1.13.0 o posterior).
//  - Si el sitio usa `providerRender: "host"`, el iframe pide dibujar al proveedor externo en ESTA
//    página: se dibuja junto al iframe (oculto mientras tanto) y se le devuelve el token.
import { baseLanguage } from "./i18n";
import { parseThemeMode, parseThemeTokens, themeQuery, type ThemeMode } from "./theme";
import {
  isTrustedMessage,
  NAMESPACE,
  PROVIDER_ACK,
  PROVIDER_ERROR,
  PROVIDER_TOKEN,
  originOf,
  parseFrameMessage,
  parseProviderRender,
  type ParentMessage,
  type ProviderRenderMessage,
  type ProviderReplyMessage,
} from "./protocol";
import { renderHostProvider, type HostProviderHandle } from "./host-provider";
import {
  parseCdata,
  parseFieldName,
  parseUiOptions,
  providerLanguageOf,
  RETRY_INTERVAL_DEFAULT_MS,
  type Appearance,
  type Execution,
  type RefreshExpired,
  type RetryMode,
  type WidgetMode,
  type WidgetSize,
} from "./options";

export interface WidgetOptions {
  readonly sitekey: string;
  /** Origen del servidor de captcha (por ejemplo `https://auth.example.com`). */
  readonly baseUrl: string;
  readonly action?: string;
  /** Dato del integrador (compatible con Turnstile): `siteverify` lo devuelve. No es secreto. */
  readonly cData?: string;
  readonly locale?: string;
  readonly theme?: "light" | "dark" | "auto";
  /** Color principal `#RRGGBB` (token de branding `primary`); valores inválidos se ignoran. */
  readonly primary?: string;
  /** Radio de borde en px, entero de 0 a 24; valores inválidos se ignoran. */
  readonly radius?: number;
  /** Segundos antes del vencimiento en los que se pide un token nuevo. */
  readonly refreshBeforeSeconds?: number;
  readonly mode?: WidgetMode;
  readonly appearance?: Appearance;
  readonly execution?: Execution;
  readonly retry?: RetryMode;
  /** Milisegundos entre reintentos automáticos (1000 a 60000, default 8000). */
  readonly retryInterval?: number;
  readonly refreshExpired?: RefreshExpired;
  readonly size?: WidgetSize;
  /**
   * Tamaño del proveedor externo con `providerRender: "host"` (`flexible` ocupa el ancho del
   * contenedor). Sin valor, el del proveedor.
   */
  readonly providerSize?: WidgetSize;
  /** Si se indica, agrega un `<input type="hidden">` con ese nombre al contenedor con el token. */
  readonly responseFieldName?: string;
  readonly callback?: (token: string) => void;
  readonly onError?: (code: string) => void;
  readonly onExpired?: () => void;
  /** `needed`: el captcha requiere a la persona (casilla, respuesta o reintento). */
  readonly onInteractive?: (needed: boolean) => void;
}

const MAX_AUTO_RETRIES = 5;

/** Cuánto se deja ver el éxito del proveedor cuando el sitio pide verlo y el host lo ocultaría. */
export const PROVIDER_SUCCESS_HOLD_MS = 1200;

const DIMENSIONS: Readonly<Record<WidgetSize, { width: string; height: string }>> = {
  normal: { width: "320px", height: "70px" },
  compact: { width: "160px", height: "140px" },
  flexible: { width: "100%", height: "70px" },
};

export class CaptchaWidget {
  private readonly iframe: HTMLIFrameElement;
  private readonly frameOrigin: string;
  private readonly field: HTMLInputElement | undefined;
  private appearance: Appearance;
  private readonly execution: Execution;
  private readonly retry: RetryMode;
  private readonly retryInterval: number;
  private readonly refreshExpired: RefreshExpired;
  private token: string | undefined;
  private expiresAt = 0;
  private expired = false;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private retryTimer: ReturnType<typeof setTimeout> | undefined;
  private retries = 0;
  private removed = false;
  private ready = false;
  private pendingExecute = false;
  private wantVisible = true;
  private provider: HostProviderHandle | undefined;
  private providerRequest: ProviderRenderMessage | undefined;
  private theme: ThemeMode | undefined;
  private themeChanged = false;
  private readonly providerSize: WidgetSize | undefined;
  private holdTimer: ReturnType<typeof setTimeout> | undefined;
  private providerDone = false;
  private readonly listener: (e: MessageEvent<unknown>) => void;

  constructor(
    container: HTMLElement,
    private readonly opts: WidgetOptions,
    private readonly now: () => number = Date.now,
  ) {
    const origin = originOf(opts.baseUrl);
    if (origin === undefined) throw new Error("baseUrl inválida");
    this.frameOrigin = origin;
    // Todo lo que llega por opciones se vuelve a validar acá (las props de React no están tipadas en runtime).
    const ui = parseUiOptions(opts);
    const mode = ui.mode;
    this.execution = ui.execution ?? "render";
    // invisible: sin UI salvo que el servidor exija a la persona; execute: se ve al ejecutar.
    this.appearance = mode === "invisible" ? "interaction-only" : (ui.appearance ?? "always");
    this.retry = ui.retry ?? "never";
    this.retryInterval = ui.retryInterval ?? RETRY_INTERVAL_DEFAULT_MS;
    this.refreshExpired = ui.refreshExpired ?? "auto";
    const size = ui.size ?? "normal";
    this.providerSize = ui.providerSize;
    this.theme = parseThemeTokens(opts).theme;
    const src = new URL("/captcha/v1/frame", origin);
    src.searchParams.set("sitekey", opts.sitekey);
    src.searchParams.set("origin", window.location.origin);
    if (opts.action !== undefined) src.searchParams.set("action", opts.action);
    // Solo el idioma base (`es-PY` -> `es`): el servidor de versiones anteriores rechaza otra forma.
    const locale = baseLanguage(opts.locale);
    if (locale !== undefined) src.searchParams.set("locale", locale);
    const cdata = parseCdata(opts.cData);
    if (cdata !== undefined) src.searchParams.set("cdata", cdata);
    if (mode !== undefined) src.searchParams.set("mode", mode);
    if (ui.execution !== undefined) src.searchParams.set("execution", ui.execution);
    if (ui.size !== undefined) src.searchParams.set("size", ui.size);
    for (const [name, value] of themeQuery(parseThemeTokens(opts)))
      src.searchParams.set(name, value);
    const iframe = document.createElement("iframe");
    iframe.src = src.toString();
    iframe.title = "captcha";
    // `allow-popups*`: el enlace del pie del sitio (`target="_blank"`) abre una pestaña normal.
    iframe.setAttribute(
      "sandbox",
      "allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox",
    );
    // Solo el origen (ya va en `origin=`): el iframe lo usa para confirmar quién lo embebe.
    iframe.setAttribute("referrerpolicy", "origin");
    iframe.setAttribute("scrolling", "no");
    iframe.style.setProperty("border", "0");
    iframe.style.setProperty("width", DIMENSIONS[size].width);
    iframe.style.setProperty("height", DIMENSIONS[size].height);
    this.iframe = iframe;
    this.setVisible(this.appearance === "always");
    container.append(iframe);
    const fieldName = parseFieldName(opts.responseFieldName);
    if (fieldName !== undefined) {
      const field = document.createElement("input");
      field.type = "hidden";
      field.name = fieldName;
      container.append(field);
      this.field = field;
    }
    this.listener = (e) => {
      this.onMessage(e);
    };
    window.addEventListener("message", this.listener);
  }

  private setVisible(visible: boolean): void {
    this.wantVisible = visible;
    this.applyVisibility();
  }

  /** Con el proveedor dibujado en el host, el iframe queda oculto aunque pida verse. */
  private applyVisibility(): void {
    if (this.wantVisible && this.provider === undefined)
      this.iframe.style.removeProperty("display");
    else this.iframe.style.setProperty("display", "none");
  }

  private removeProvider(): void {
    if (this.holdTimer !== undefined) clearTimeout(this.holdTimer);
    this.holdTimer = undefined;
    if (this.provider === undefined) return;
    this.provider.remove();
    this.provider = undefined;
    this.applyVisibility();
  }

  private reply(msg: ProviderReplyMessage): void {
    this.iframe.contentWindow?.postMessage(msg, this.frameOrigin);
  }

  private showProvider(request: ProviderRenderMessage): void {
    this.removeProvider();
    this.reply({ type: PROVIDER_ACK, id: request.id });
    this.providerRequest = request;
    this.drawProvider(request);
  }

  private drawProvider(request: ProviderRenderMessage): void {
    this.providerDone = false;
    const { id } = request;
    // Lo pasado al widget manda sobre lo que traiga el pedido.
    const language = providerLanguageOf(this.opts.locale);
    const effective: ProviderRenderMessage = {
      ...request,
      ...(this.theme === undefined ? {} : { theme: this.theme }),
      ...(this.providerSize === undefined ? {} : { size: this.providerSize }),
      ...(language === undefined ? {} : { language }),
    };
    // El `appearance` del servidor manda sobre el del host.
    const appearance = request.appearance ?? this.appearance;
    const hostHides = this.appearance !== "always";
    const slot = document.createElement("div");
    slot.className = "gdn-provider";
    this.iframe.after(slot);
    this.provider = renderHostProvider(slot, effective, appearance, {
      onToken: (token) => {
        this.providerDone = true;
        this.reply({ type: PROVIDER_TOKEN, id, token });
        if (appearance !== "always") this.removeProvider();
        else if (hostHides) {
          this.holdTimer = setTimeout(() => {
            this.removeProvider();
          }, PROVIDER_SUCCESS_HOLD_MS);
        }
      },
      onError: (code) => {
        this.removeProvider();
        this.reply({ type: PROVIDER_ERROR, id, code });
      },
    });
    this.applyVisibility();
  }

  private onMessage(e: MessageEvent<unknown>): void {
    if (this.removed || !isTrustedMessage(e, this.frameOrigin, this.iframe.contentWindow)) return;
    const request = parseProviderRender(e.data);
    if (request !== undefined) {
      this.showProvider(request);
      return;
    }
    const msg = parseFrameMessage(e.data);
    if (msg === undefined) return;
    switch (msg.type) {
      case "token":
        this.token = msg.token;
        this.expiresAt = msg.expiresAt * 1000;
        this.expired = false;
        this.retries = 0;
        this.clearRetry();
        if (this.field !== undefined) this.field.value = msg.token;
        if (this.appearance === "interaction-only") this.setVisible(false);
        this.opts.callback?.(msg.token);
        this.scheduleRenewal();
        break;
      case "error":
        this.removeProvider();
        this.opts.onError?.(msg.code);
        this.scheduleRetry();
        break;
      case "expired":
        this.expire();
        break;
      case "resize":
        this.iframe.style.setProperty("height", `${String(msg.height)}px`);
        break;
      case "ready":
        this.ready = true;
        // Un `setTheme` anterior a que el iframe escuchara no está en su URL: se le repite.
        if (this.themeChanged && this.theme !== undefined) {
          this.post({ ns: NAMESPACE, type: "theme", theme: this.theme });
        }
        // Modo invisible definido en el sitio (no en el cliente): sin UI salvo que haga falta.
        if (msg.mode === "invisible" && this.appearance === "always") {
          this.appearance = "interaction-only";
          this.setVisible(false);
        }
        if (this.pendingExecute) {
          this.pendingExecute = false;
          this.post({ ns: NAMESPACE, type: "execute" });
        }
        break;
      case "interactive":
        // Un éxito del proveedor que seguía a la vista no puede tapar un pedido nuevo del iframe.
        if (msg.needed && this.providerDone) this.removeProvider();
        // El iframe necesita a la persona: se ve aunque el modo sea invisible o interaction-only.
        if (msg.needed) this.setVisible(true);
        else if (this.appearance !== "always") this.setVisible(false);
        this.opts.onInteractive?.(msg.needed);
        break;
    }
  }

  private clearRetry(): void {
    if (this.retryTimer !== undefined) clearTimeout(this.retryTimer);
    this.retryTimer = undefined;
  }

  private scheduleRetry(): void {
    if (this.retry !== "auto" || this.retries >= MAX_AUTO_RETRIES) return;
    this.clearRetry();
    this.retries += 1;
    this.retryTimer = setTimeout(() => {
      this.post({ ns: NAMESPACE, type: "refresh" });
    }, this.retryInterval);
  }

  private scheduleRenewal(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    if (this.refreshExpired === "auto") {
      const lead = (this.opts.refreshBeforeSeconds ?? 30) * 1000;
      const delay = Math.max(1000, this.expiresAt - this.now() - lead);
      this.timer = setTimeout(() => {
        this.post({ ns: NAMESPACE, type: "refresh" });
      }, delay);
      return;
    }
    // manual / never: no se renueva solo; al vencer se avisa (y con `manual` se ofrece verificar de nuevo).
    const delay = Math.max(0, this.expiresAt - this.now());
    this.timer = setTimeout(() => {
      this.expire();
      if (this.refreshExpired === "manual") {
        this.setVisible(true);
        this.post({ ns: NAMESPACE, type: "expired" });
      }
    }, delay);
  }

  private expire(): void {
    this.removeProvider();
    this.token = undefined;
    this.expired = true;
    if (this.field !== undefined) this.field.value = "";
    this.opts.onExpired?.();
  }

  private post(msg: ParentMessage): void {
    this.iframe.contentWindow?.postMessage(msg, this.frameOrigin);
  }

  getResponse(): string | undefined {
    return this.token !== undefined && this.now() < this.expiresAt ? this.token : undefined;
  }

  isExpired(): boolean {
    return this.expired || (this.token !== undefined && this.now() >= this.expiresAt);
  }

  /** Arranca la verificación (con `execution: "execute"`); sin efecto si ya hay token vigente. */
  execute(): void {
    if (this.removed || this.getResponse() !== undefined) return;
    if (this.appearance === "execute") this.setVisible(true);
    if (this.ready) this.post({ ns: NAMESPACE, type: "execute" });
    else this.pendingExecute = true;
  }

  /**
   * Cambia el tema del iframe y del proveedor dibujado en la página; un valor desconocido se ignora.
   * Los proveedores no cambian de tema solos: se quitan y se vuelven a dibujar. Si el proveedor
   * visible ya había dado el token, ese token se descarta (`onExpired`) y se verifica de nuevo.
   */
  setTheme(theme: ThemeMode): void {
    const next = parseThemeMode(theme);
    if (this.removed || next === undefined || next === this.theme) return;
    this.theme = next;
    this.themeChanged = true;
    if (this.ready) this.post({ ns: NAMESPACE, type: "theme", theme: next });
    // Sin proveedor a la vista (o con el éxito por retirarse) no hay nada que redibujar.
    if (this.provider === undefined || this.holdTimer !== undefined) return;
    if (!this.providerDone) {
      // Mismo pedido: el iframe sigue esperando ese `id`, y el widget quitado ya no avisa.
      const request = this.providerRequest;
      if (request === undefined) return;
      this.removeProvider();
      this.drawProvider(request);
    } else if (this.token !== undefined) {
      this.expire();
      this.reset();
      if (this.execution === "execute") this.execute();
    }
  }

  reset(): void {
    this.removeProvider();
    this.token = undefined;
    this.expired = false;
    this.retries = 0;
    if (this.field !== undefined) this.field.value = "";
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.clearRetry();
    if (this.execution === "execute" && this.appearance !== "always") this.setVisible(false);
    this.post({ ns: NAMESPACE, type: "reset" });
  }

  remove(): void {
    this.removed = true;
    this.removeProvider();
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.clearRetry();
    window.removeEventListener("message", this.listener);
    this.iframe.remove();
    this.field?.remove();
  }
}
