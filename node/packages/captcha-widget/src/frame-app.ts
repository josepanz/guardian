// Aplicación del iframe aislado. Patrón: máquina simple por tipo de desafío — pide un desafío, lo
// resuelve (solo o con la persona), lo envía al servidor (que verifica TODO) y, si es correcto,
// canjea el ticket y entrega el token al widget por postMessage con `targetOrigin` fijo al origen
// del sitio (validado por el servidor al servir el frame; nunca del hash de la URL). Solo acepta
// mensajes cuyo origen sea ese y cuya fuente sea la ventana padre. Estilos solo por CSSOM (la CSP del
// frame prohíbe estilos en línea). El campo señuelo (honeypot) viaja como `hp`.
// Con `providerRender: "host"` el proveedor externo lo dibuja la página del sitio: el iframe lo pide
// por mensaje y recibe el token (ver `protocol.ts`).
import { CaptchaApi, HttpError, isWebdriver, type Challenge, type InteractionSignals } from "./api";
import type { Execution, WidgetMode, WidgetSize } from "./options";
import { t } from "./i18n";
import {
  providerFailure,
  providerParamsOf,
  runProvider,
  type GatewayAnswer,
  type ProviderFailure,
  type ProviderParams,
} from "./gateway-provider";
import {
  HOST_PROVIDERS,
  isTrustedMessage,
  NAMESPACE,
  originOf,
  parseParentMessage,
  parseProviderReply,
  PROVIDER_ERROR,
  PROVIDER_RENDER,
  PROVIDER_TOKEN,
  type FrameMessage,
  type HostProviderError,
  type ProviderReplyMessage,
} from "./protocol";
import { solvePow } from "./pow";
import { framePalette, type FramePalette, type ThemeMode, type ThemeTokens } from "./theme";

export interface FrameConfig {
  readonly sitekey: string;
  readonly parentOrigin: string;
  readonly action: string;
  readonly locale: string;
  /** Tokens de tema ya validados (`theme`, `primary`, `radius`). */
  readonly theme?: ThemeTokens;
  /** Modo de UI (default `managed`), ejecución (default `render`) y tamaño (default `normal`). */
  readonly mode?: WidgetMode;
  readonly execution?: Execution;
  readonly size?: WidgetSize;
  /** Dato del integrador que viaja en `issue`. */
  readonly cdata?: string;
}

type Style = Partial<Record<string, string>>;

function apply(node: HTMLElement, style: Style): void {
  for (const [k, v] of Object.entries(style)) if (v !== undefined) node.style.setProperty(k, v);
}

const prefersDark = (): boolean =>
  typeof window.matchMedia === "function" &&
  window.matchMedia("(prefers-color-scheme: dark)").matches;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  style: Style = {},
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  apply(node, style);
  if (text !== undefined) node.textContent = text;
  return node;
}

const BASE_FONT: Style = {
  "font-family": "system-ui, sans-serif",
  "font-size": "14px",
};

const MAX_POINTER_MOVES = 10_000;
const MAX_RATE_LIMIT_RETRIES = 3;
const ERROR_COLOR = "#dc2626";

/** Plazo para que la página host confirme que va a dibujar al proveedor. */
export const PROVIDER_ACK_TIMEOUT_MS = 5000;

/** La persona (o el sitio) reinició el widget mientras se esperaba al proveedor del host. */
class Aborted extends Error {}

/**
 * Origen de quien embebe el iframe según el navegador (`ancestorOrigins` o, donde no existe,
 * `referrer`), solo si coincide con el que el servidor validó contra los hostnames del sitio.
 */
export function resolveHostOrigin(
  validated: string,
  env: { readonly ancestorOrigins?: ArrayLike<string> | undefined; readonly referrer: string },
): string | undefined {
  const actual = env.ancestorOrigins?.[0] ?? originOf(env.referrer);
  return actual === validated ? actual : undefined;
}

/** Lo medido en la casilla. `interacted` es `isTrusted` del evento: un evento sintético no cuenta. */
interface ClickSignals {
  readonly interacted: boolean;
  readonly clickDelayMs: number;
  readonly pointerMoves: number;
}

type CheckboxState = "idle" | "busy" | "done" | "error";

export class FrameApp {
  private readonly api: CaptchaApi;
  private readonly honeypot: HTMLInputElement;
  private readonly box: HTMLElement;
  private running = false;
  private pal: FramePalette;
  private readonly radius: string;
  private base: Style;
  private themeMode: ThemeMode | undefined;
  /** Colores de cada nodo, para repintarlo al cambiar el tema sin perder sus eventos. */
  private readonly painters = new WeakMap<HTMLElement, () => Style>();
  private readonly mode: WidgetMode;
  private readonly execution: Execution;
  private readonly size: WidgetSize;
  private lastClick: ClickSignals | undefined;
  private rateLimitTimer: ReturnType<typeof setTimeout> | undefined;
  private rateLimitRetries = 0;
  private onProviderReply: ((msg: ProviderReplyMessage) => void) | undefined;
  private abortProvider: (() => void) | undefined;
  private providerSeq = 0;
  private readonly instance = Math.random().toString(36).slice(2, 10);

  constructor(
    private readonly root: HTMLElement,
    private readonly cfg: FrameConfig,
    private readonly parent: Window,
    base: string,
  ) {
    this.api = new CaptchaApi(base, cfg.sitekey);
    this.mode = cfg.mode ?? "managed";
    this.execution = cfg.execution ?? "render";
    this.size = cfg.size ?? "normal";
    const tokens = cfg.theme ?? {};
    this.themeMode = tokens.theme;
    this.pal = framePalette(tokens, prefersDark());
    this.radius = `${String(tokens.radius ?? 6)}px`;
    this.base = { ...BASE_FONT, color: this.pal.text };
    this.box = this.themed(
      el("div", {
        ...this.base,
        padding: "8px",
        "box-sizing": "border-box",
        "border-radius": this.radius,
      }),
      () => ({ color: this.pal.text, background: this.pal.bg }),
    );
    this.honeypot = el("input", {
      position: "absolute",
      left: "-10000px",
      width: "1px",
      height: "1px",
      opacity: "0",
    });
    this.honeypot.type = "text";
    this.honeypot.name = "website";
    this.honeypot.tabIndex = -1;
    this.honeypot.autocomplete = "off";
    this.honeypot.setAttribute("aria-hidden", "true");
    this.root.append(this.honeypot, this.box);
  }

  /** Aplica los colores de `paint` al nodo y los recuerda para `applyTheme`. */
  private themed<E extends HTMLElement>(node: E, paint: () => Style): E {
    apply(node, paint());
    this.painters.set(node, paint);
    return node;
  }

  /** Repinta lo que está a la vista con otro modo de tema (`primary` y `radius` no cambian). */
  private applyTheme(theme: ThemeMode): void {
    this.themeMode = theme;
    this.pal = framePalette({ ...this.cfg.theme, theme }, prefersDark());
    this.base = { ...BASE_FONT, color: this.pal.text };
    for (const node of [this.box, ...this.box.querySelectorAll<HTMLElement>("*")]) {
      const paint = this.painters.get(node);
      if (paint !== undefined) apply(node, paint());
    }
  }

  start(): void {
    window.addEventListener("message", (e: MessageEvent<unknown>) => {
      if (!isTrustedMessage(e, this.cfg.parentOrigin, this.parent)) return;
      const reply = parseProviderReply(e.data);
      if (reply !== undefined) {
        this.onProviderReply?.(reply);
        return;
      }
      const msg = parseParentMessage(e.data);
      if (msg === undefined) return;
      if (msg.type === "theme") this.applyTheme(msg.theme);
      else if (msg.type === "reset" && this.abortProvider !== undefined) this.abortProvider();
      else if (msg.type === "expired") this.showRefresh();
      else if (msg.type === "reset" && this.execution === "execute") this.idle();
      else void this.run();
    });
    this.send({ ns: NAMESPACE, type: "ready", mode: this.mode });
    if (this.execution === "execute") this.idle();
    else void this.run();
  }

  private send(msg: FrameMessage): void {
    this.parent.postMessage(msg, this.cfg.parentOrigin);
  }

  private interactive(needed: boolean): void {
    this.send({ ns: NAMESPACE, type: "interactive", needed });
  }

  /** Estado de texto (con spinner si hay trabajo en curso); `invisible` no pinta nada. */
  private text(message: string, busy = false): void {
    if (this.mode === "invisible") {
      this.box.replaceChildren();
      return;
    }
    const row = el("div", { display: "flex", "align-items": "center", gap: "8px" });
    row.setAttribute("role", "status");
    if (busy) row.append(this.spinner(16));
    row.append(el("span", {}, message));
    this.box.replaceChildren(row);
  }

  /** Esperando `execute()`: sin trabajo ni ruido. */
  private idle(): void {
    this.box.replaceChildren();
  }

  private spinner(px: number): HTMLElement {
    const node = this.themed(
      el("div", {
        width: `${String(px)}px`,
        height: `${String(px)}px`,
        "box-sizing": "border-box",
        "border-radius": "50%",
        "flex-shrink": "0",
      }),
      () => ({ border: `2px solid ${this.pal.track}`, "border-top-color": this.pal.primary }),
    );
    node.setAttribute("aria-hidden", "true");
    // WAAPI (no hojas de estilo): la CSP del frame prohíbe estilos en línea.
    if (typeof node.animate === "function") {
      node.animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], {
        duration: 800,
        iterations: Infinity,
      });
    }
    return node;
  }

  /** `again`: la persona ya hizo click en la casilla de error; ese click vale para el reintento. */
  async run(again?: ClickSignals): Promise<void> {
    if (this.running) return;
    this.running = true;
    if (this.rateLimitTimer !== undefined) clearTimeout(this.rateLimitTimer);
    this.rateLimitTimer = undefined;
    let clicked = again !== undefined;
    let restart = false;
    this.lastClick = again;
    try {
      if (again === undefined) this.text(t(this.cfg.locale, "verifying"), true);
      else this.drawCheckbox("busy");
      let challenge = await this.issue();
      for (let attempt = 0; attempt < 3; attempt++) {
        if (challenge.interaction === "click" && this.lastClick === undefined) {
          // El desafío no arranca hasta el click: la casilla es la puerta del resolvedor.
          this.lastClick = await this.askClick("idle");
          clicked = true;
          this.drawCheckbox("busy");
        }
        const solveStart = performance.now();
        const answer = await this.collect(challenge);
        const solveMs = Math.round(performance.now() - solveStart);
        const res = await this.api.solve(challenge.challenge, answer, this.honeypot.value);
        if (res.success) {
          const { token, expiresAt } = await this.api.redeem(res.ticket, this.signals(solveMs));
          if (clicked) this.drawCheckbox("done");
          else this.text(t(this.cfg.locale, "done"));
          this.interactive(false);
          this.rateLimitRetries = 0;
          this.send({ ns: NAMESPACE, type: "token", token, expiresAt });
          return;
        }
        challenge = res.next ?? (await this.issue());
      }
      this.fail("failed", clicked);
    } catch (e) {
      if (e instanceof Aborted) restart = true;
      else if (e instanceof HttpError && e.status === 429)
        this.rateLimited(e.retryAfterSeconds ?? 60);
      else this.fail("failed", clicked);
    } finally {
      this.running = false;
    }
    if (restart) {
      if (this.execution === "execute") this.idle();
      else await this.run();
    }
  }

  /**
   * 429 del servidor (límite por sitio o escalada por volumen): se informa con el tiempo de espera y se
   * reintenta solo al vencer `Retry-After` (hasta 3 veces seguidas; luego queda el botón).
   */
  private rateLimited(seconds: number): void {
    this.send({ ns: NAMESPACE, type: "error", code: "rate-limited" });
    this.interactive(true);
    this.showRetry(t(this.cfg.locale, "rateLimited").replace("{seconds}", String(seconds)));
    if (this.rateLimitRetries >= MAX_RATE_LIMIT_RETRIES) return;
    this.rateLimitRetries += 1;
    this.rateLimitTimer = setTimeout(() => {
      this.rateLimitTimer = undefined;
      this.interactive(false);
      void this.run();
    }, seconds * 1000);
  }

  private issue(): Promise<Challenge> {
    return this.api.issue(
      this.hostOfParent(),
      this.cfg.action,
      this.cfg.locale,
      this.honeypot.value,
      this.cfg.cdata,
    );
  }

  private signals(solveMs: number): InteractionSignals {
    const click = this.lastClick;
    return {
      interacted: click?.interacted ?? false,
      webdriver: isWebdriver(),
      solveMs,
      ...(click === undefined
        ? {}
        : { clickDelayMs: click.clickDelayMs, pointerMoves: click.pointerMoves }),
    };
  }

  private hostOfParent(): string {
    return new URL(this.cfg.parentOrigin).hostname;
  }

  /** Falla: con casilla, vuelve a la casilla con el error (otro click reintenta); sin ella, ofrece reintentar. */
  private fail(code: string, clicked: boolean): void {
    this.send({ ns: NAMESPACE, type: "error", code });
    this.interactive(true);
    if (clicked) {
      void this.askClick("error").then((click) => this.run(click));
      return;
    }
    this.showRetry(t(this.cfg.locale, "failed"));
  }

  private showRetry(message: string): void {
    const button = this.themed(
      el(
        "button",
        {
          ...this.base,
          padding: "4px 10px",
          margin: "0 0 0 6px",
          color: "#ffffff",
          border: "0",
          "border-radius": this.radius,
          cursor: "pointer",
        },
        t(this.cfg.locale, "retry"),
      ),
      () => ({ background: this.pal.primary }),
    );
    button.type = "button";
    button.addEventListener("click", () => {
      this.interactive(false);
      void this.run();
    });
    const row = el("div");
    row.setAttribute("role", "alert");
    row.append(el("span", {}, message), button);
    this.box.replaceChildren(row);
  }

  /** `expired` con `refreshExpired` manual: ofrece verificar de nuevo (el padre ya vació el token). */
  private showRefresh(): void {
    this.interactive(true);
    this.showRetry(t(this.cfg.locale, "expired"));
  }

  // ------------------------------------------------------------ casilla

  /** Pinta la casilla; devuelve el nodo `role=checkbox` (para foco y eventos). */
  private drawCheckbox(state: CheckboxState): { box: HTMLElement; wrap: HTMLElement } {
    const stacked = this.size === "compact";
    const wrap = el("div", {
      display: "flex",
      "flex-direction": stacked ? "column" : "row",
      "align-items": stacked ? "flex-start" : "center",
      gap: "10px",
      cursor: state === "idle" || state === "error" ? "pointer" : "default",
      "user-select": "none",
    });
    const done = state === "done";
    const box = this.themed(
      el("div", {
        width: "24px",
        height: "24px",
        "box-sizing": "border-box",
        display: "flex",
        "align-items": "center",
        "justify-content": "center",
        "flex-shrink": "0",
        color: "#ffffff",
        "border-radius": this.radius,
        "font-weight": "700",
      }),
      () => ({
        border: `2px solid ${state === "error" ? ERROR_COLOR : done ? this.pal.primary : this.pal.border}`,
        background: done ? this.pal.primary : this.pal.track,
      }),
    );
    box.setAttribute("role", "checkbox");
    box.setAttribute("aria-checked", done ? "true" : "false");
    box.setAttribute("aria-busy", state === "busy" ? "true" : "false");
    if (state === "busy") box.setAttribute("aria-disabled", "true");
    box.tabIndex = state === "busy" || done ? -1 : 0;
    const labelId = "gdn-label";
    box.setAttribute("aria-labelledby", labelId);
    if (state === "busy") box.append(this.spinner(14));
    if (done) box.textContent = "\u2713";
    const label = el("span", {}, t(this.cfg.locale, "notRobot"));
    label.id = labelId;
    const nodes: HTMLElement[] = [box, label];
    if (state === "error") {
      const msg = el(
        "span",
        { color: ERROR_COLOR, "font-size": "12px" },
        t(this.cfg.locale, "retryClick"),
      );
      msg.setAttribute("role", "alert");
      nodes.push(msg);
    }
    wrap.append(...nodes);
    this.box.replaceChildren(wrap);
    // :focus-visible no se puede dar por hoja de estilo (CSP): se refleja por CSSOM.
    box.addEventListener("focus", () => {
      let visible = true;
      try {
        visible = box.matches(":focus-visible");
      } catch {
        // selector no soportado: se muestra el foco (lo seguro para accesibilidad)
      }
      if (visible) {
        box.style.setProperty("outline", `2px solid ${this.pal.primary}`);
        box.style.setProperty("outline-offset", "2px");
      }
    });
    box.addEventListener("blur", () => {
      box.style.removeProperty("outline");
      box.style.removeProperty("outline-offset");
    });
    return { box, wrap };
  }

  /** Muestra la casilla y espera el click (o Espacio/Enter). Mide retraso y movimientos del puntero. */
  private askClick(state: "idle" | "error"): Promise<ClickSignals> {
    this.interactive(true);
    const { box, wrap } = this.drawCheckbox(state);
    return new Promise((resolve) => {
      const shownAt = performance.now();
      let moves = 0;
      let settled = false;
      const onMove = (): void => {
        if (moves < MAX_POINTER_MOVES) moves += 1;
      };
      document.addEventListener("pointermove", onMove);
      const activate = (e: Event): void => {
        if (settled) return;
        settled = true;
        document.removeEventListener("pointermove", onMove);
        this.interactive(false);
        resolve({
          interacted: e.isTrusted,
          clickDelayMs: Math.min(600_000, Math.round(performance.now() - shownAt)),
          pointerMoves: moves,
        });
      };
      wrap.addEventListener("click", activate);
      box.addEventListener("keydown", (e) => {
        if (e.key === " " || e.key === "Enter") {
          e.preventDefault();
          activate(e);
        }
      });
      if (state === "error") box.focus();
    });
  }

  private async collect(c: Challenge): Promise<unknown> {
    switch (c.kind) {
      case "pow":
        return this.collectPow(c);
      case "bypass":
        return {};
      default:
        // Estos desafíos necesitan a la persona: el iframe debe verse mientras duran.
        this.interactive(true);
        try {
          return await this.collectInteractive(c);
        } finally {
          this.interactive(false);
        }
    }
  }

  private collectInteractive(c: Challenge): Promise<unknown> {
    switch (c.kind) {
      case "arithmetic":
        return this.collectText(
          `${String(c.params.a)} ${String(c.params.op)} ${String(c.params.b)} = ?`,
        );
      case "riddle":
        return this.collectText(typeof c.params.prompt === "string" ? c.params.prompt : "");
      case "slider":
        return this.collectSlider(c);
      default:
        return this.collectGateway(c);
    }
  }

  private async collectPow(c: Challenge): Promise<unknown> {
    // Con casilla, el progreso lo muestra la propia casilla (spinner, aria-busy).
    if (this.lastClick === undefined) this.text(t(this.cfg.locale, "solving"), true);
    const seed = c.params.seed;
    const bits = c.params.bits;
    if (typeof seed !== "string" || typeof bits !== "number") throw new Error("bad-params");
    return { nonce: await solvePow(seed, bits) };
  }

  private collectText(label: string): Promise<unknown> {
    return new Promise((resolve) => {
      const input = this.themed(
        el("input", {
          ...this.base,
          padding: "4px",
          width: "120px",
          "border-radius": this.radius,
        }),
        () => ({
          color: this.pal.text,
          background: this.pal.bg === "transparent" ? "#ffffff" : this.pal.track,
          border: `1px solid ${this.pal.border}`,
        }),
      );
      input.type = "text";
      input.autocomplete = "off";
      input.placeholder = t(this.cfg.locale, "answer");
      input.setAttribute("aria-label", label);
      const button = this.themed(
        el(
          "button",
          {
            ...this.base,
            padding: "4px 10px",
            margin: "0 0 0 6px",
            color: "#ffffff",
            border: "0",
            "border-radius": this.radius,
          },
          t(this.cfg.locale, "submit"),
        ),
        () => ({ background: this.pal.primary }),
      );
      button.type = "button";
      const submit = (): void => {
        resolve(input.value);
      };
      button.addEventListener("click", submit);
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") submit();
      });
      this.box.replaceChildren(el("div", { "margin-bottom": "6px" }, label), input, button);
      input.focus();
    });
  }

  private collectSlider(c: Challenge): Promise<unknown> {
    const width = Number(c.params.trackWidth);
    const target = Number(c.params.target);
    return new Promise((resolve) => {
      const track = this.themed(
        el("div", {
          position: "relative",
          width: `${String(width + 30)}px`,
          height: "30px",
          "border-radius": "15px",
          "touch-action": "none",
        }),
        () => ({ background: this.pal.track }),
      );
      const mark = this.themed(
        el("div", {
          position: "absolute",
          left: `${String(target)}px`,
          top: "3px",
          width: "24px",
          height: "24px",
          "border-radius": "12px",
          "box-sizing": "border-box",
        }),
        () => ({ border: `2px dashed ${this.pal.border}` }),
      );
      const handle = this.themed(
        el("div", {
          position: "absolute",
          left: "0px",
          top: "0px",
          width: "30px",
          height: "30px",
          "border-radius": "15px",
          cursor: "grab",
        }),
        () => ({ background: this.pal.primary }),
      );
      track.append(mark, handle);
      let dragging = false;
      let startX = 0;
      let offset = 0;
      handle.addEventListener("pointerdown", (e) => {
        dragging = true;
        startX = e.clientX - offset;
        handle.setPointerCapture(e.pointerId);
      });
      handle.addEventListener("pointermove", (e) => {
        if (!dragging) return;
        offset = Math.min(width, Math.max(0, e.clientX - startX));
        handle.style.setProperty("left", `${String(offset)}px`);
      });
      handle.addEventListener("pointerup", () => {
        if (!dragging) return;
        dragging = false;
        resolve({ offset: Math.round(offset) });
      });
      this.box.replaceChildren(
        el("div", { "margin-bottom": "6px" }, t(this.cfg.locale, "slide")),
        track,
      );
    });
  }

  /** Dibuja el widget del proveedor (modo gateway). Si falla en el navegador, informa el motivo al servidor. */
  private collectGateway(c: Challenge): Promise<unknown> {
    const params = providerParamsOf(c.params);
    if (params === undefined) return Promise.resolve(providerFailure("provider-error"));
    if (c.params.providerRender === "host") return this.collectFromHost(params, c.params);
    const slot = el("div");
    this.box.replaceChildren(slot);
    return runProvider(slot, params);
  }

  /**
   * La página host no puede dibujar al proveedor: se avisa al sitio y el motivo viaja al servidor,
   * que decide si hay desafío local de respaldo (igual que cuando falla el proveedor).
   */
  private hostUnavailable(): GatewayAnswer {
    this.send({ ns: NAMESPACE, type: "error", code: "provider-host-unavailable" });
    return providerFailure("host-unavailable");
  }

  /** Pide a la página host que dibuje al proveedor y espera su token (o el motivo del fallo). */
  private collectFromHost(
    params: ProviderParams,
    raw: Readonly<Record<string, unknown>>,
  ): Promise<GatewayAnswer> {
    const origin = resolveHostOrigin(this.cfg.parentOrigin, {
      ancestorOrigins: (window.location as { ancestorOrigins?: ArrayLike<string> }).ancestorOrigins,
      referrer: document.referrer,
    });
    const provider = HOST_PROVIDERS.find((p) => p === params.provider);
    if (origin === undefined || provider === undefined) {
      return Promise.resolve(this.hostUnavailable());
    }
    this.text(t(this.cfg.locale, "verifying"), true);
    this.providerSeq += 1;
    const id = `${this.instance}-${String(this.providerSeq)}`;
    const failures: Readonly<Record<HostProviderError, ProviderFailure>> = {
      "provider-load-failed": `${provider}-load-failed`,
      "provider-error": "provider-error",
      "provider-expired": "provider-expired",
    };
    return new Promise((resolve, reject) => {
      const finish = (): void => {
        clearTimeout(ack);
        this.onProviderReply = undefined;
        this.abortProvider = undefined;
      };
      // Un widget anterior a 1.13.0 ignora el pedido: sin confirmación no se espera para siempre.
      const ack = setTimeout(() => {
        finish();
        resolve(this.hostUnavailable());
      }, PROVIDER_ACK_TIMEOUT_MS);
      this.abortProvider = (): void => {
        finish();
        reject(new Aborted());
      };
      this.onProviderReply = (msg): void => {
        if (msg.id !== id) return;
        clearTimeout(ack);
        if (msg.type === PROVIDER_TOKEN) {
          finish();
          resolve({ token: msg.token });
        } else if (msg.type === PROVIDER_ERROR) {
          finish();
          resolve(providerFailure(failures[msg.code]));
        }
      };
      const appearance = typeof raw.appearance === "string" ? raw.appearance : undefined;
      this.parent.postMessage(
        {
          type: PROVIDER_RENDER,
          id,
          provider,
          siteKey: params.siteKey,
          scriptUrl: params.scriptUrl,
          ...(params.action === undefined ? {} : { action: params.action }),
          ...(params.cdata === undefined ? {} : { cdata: params.cdata }),
          ...(appearance === undefined ? {} : { appearance }),
          ...(this.themeMode === undefined ? {} : { theme: this.themeMode }),
        },
        origin,
      );
    });
  }
}
