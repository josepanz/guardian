// Aplicación del iframe aislado. Patrón: máquina simple por tipo de desafío — pide un desafío, lo
// resuelve (solo o con la persona), lo envía al servidor (que verifica TODO) y, si es correcto,
// canjea el ticket y entrega el token al widget por postMessage con `targetOrigin` fijo al origen
// del sitio (validado por el servidor al servir el frame; nunca del hash de la URL). Solo acepta
// mensajes cuyo origen sea ese y cuya fuente sea la ventana padre. Estilos solo por CSSOM (la CSP del
// frame prohíbe estilos en línea). El campo señuelo (honeypot) viaja como `hp`.
import { CaptchaApi, type Challenge } from "./api";
import { t } from "./i18n";
import { isTrustedMessage, NAMESPACE, parseParentMessage, type FrameMessage } from "./protocol";
import { solvePow } from "./pow";
import { framePalette, type FramePalette, type ThemeTokens } from "./theme";

export interface FrameConfig {
  readonly sitekey: string;
  readonly parentOrigin: string;
  readonly action: string;
  readonly locale: string;
  /** Tokens de tema ya validados (`theme`, `primary`, `radius`). */
  readonly theme?: ThemeTokens;
}

type Style = Partial<Record<string, string>>;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  style: Style = {},
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(style)) if (v !== undefined) node.style.setProperty(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

const BASE_FONT: Style = {
  "font-family": "system-ui, sans-serif",
  "font-size": "14px",
};

export class FrameApp {
  private readonly api: CaptchaApi;
  private readonly honeypot: HTMLInputElement;
  private readonly box: HTMLElement;
  private running = false;
  private readonly pal: FramePalette;
  private readonly radius: string;
  private readonly base: Style;

  constructor(
    private readonly root: HTMLElement,
    private readonly cfg: FrameConfig,
    private readonly parent: Window,
    base: string,
  ) {
    this.api = new CaptchaApi(base, cfg.sitekey);
    const tokens = cfg.theme ?? {};
    const prefersDark =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
    this.pal = framePalette(tokens, prefersDark);
    this.radius = `${String(tokens.radius ?? 6)}px`;
    this.base = { ...BASE_FONT, color: this.pal.text };
    this.box = el("div", {
      ...this.base,
      padding: "8px",
      "box-sizing": "border-box",
      background: this.pal.bg,
      "border-radius": this.radius,
    });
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

  start(): void {
    window.addEventListener("message", (e: MessageEvent<unknown>) => {
      if (!isTrustedMessage(e, this.cfg.parentOrigin, this.parent)) return;
      const msg = parseParentMessage(e.data);
      if (msg !== undefined) void this.run();
    });
    void this.run();
  }

  private send(msg: FrameMessage): void {
    this.parent.postMessage(msg, this.cfg.parentOrigin);
  }

  private text(message: string): void {
    this.box.replaceChildren(el("span", {}, message));
  }

  async run(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      this.text(t(this.cfg.locale, "verifying"));
      let challenge = await this.api.issue(
        this.hostOfParent(),
        this.cfg.action,
        this.cfg.locale,
        this.honeypot.value,
      );
      for (let attempt = 0; attempt < 3; attempt++) {
        const answer = await this.collect(challenge);
        const res = await this.api.solve(challenge.challenge, answer, this.honeypot.value);
        if (res.success) {
          const { token, expiresAt } = await this.api.redeem(res.ticket);
          this.text(t(this.cfg.locale, "done"));
          this.send({ ns: NAMESPACE, type: "token", token, expiresAt });
          return;
        }
        challenge =
          res.next ??
          (await this.api.issue(
            this.hostOfParent(),
            this.cfg.action,
            this.cfg.locale,
            this.honeypot.value,
          ));
      }
      this.fail("failed");
    } catch {
      this.fail("failed");
    } finally {
      this.running = false;
    }
  }

  private hostOfParent(): string {
    return new URL(this.cfg.parentOrigin).hostname;
  }

  private fail(code: string): void {
    this.text(t(this.cfg.locale, "failed"));
    this.send({ ns: NAMESPACE, type: "error", code });
  }

  private collect(c: Challenge): Promise<unknown> {
    switch (c.kind) {
      case "pow":
        return this.collectPow(c);
      case "arithmetic":
        return this.collectText(
          `${String(c.params.a)} ${String(c.params.op)} ${String(c.params.b)} = ?`,
        );
      case "riddle":
        return this.collectText(typeof c.params.prompt === "string" ? c.params.prompt : "");
      case "slider":
        return this.collectSlider(c);
      case "gateway":
        return this.collectGateway(c);
    }
  }

  private async collectPow(c: Challenge): Promise<unknown> {
    this.text(t(this.cfg.locale, "solving"));
    const seed = c.params.seed;
    const bits = c.params.bits;
    if (typeof seed !== "string" || typeof bits !== "number") throw new Error("bad-params");
    return { nonce: await solvePow(seed, bits) };
  }

  private collectText(label: string): Promise<unknown> {
    return new Promise((resolve) => {
      const input = el("input", {
        ...this.base,
        padding: "4px",
        width: "120px",
        background: this.pal.bg === "transparent" ? "#ffffff" : this.pal.track,
        border: `1px solid ${this.pal.border}`,
        "border-radius": this.radius,
      });
      input.type = "text";
      input.autocomplete = "off";
      input.placeholder = t(this.cfg.locale, "answer");
      input.setAttribute("aria-label", label);
      const button = el(
        "button",
        {
          ...this.base,
          padding: "4px 10px",
          margin: "0 0 0 6px",
          background: this.pal.primary,
          color: "#ffffff",
          border: "0",
          "border-radius": this.radius,
        },
        t(this.cfg.locale, "submit"),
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
      const track = el("div", {
        position: "relative",
        width: `${String(width + 30)}px`,
        height: "30px",
        background: this.pal.track,
        "border-radius": "15px",
        "touch-action": "none",
      });
      const mark = el("div", {
        position: "absolute",
        left: `${String(target)}px`,
        top: "3px",
        width: "24px",
        height: "24px",
        border: `2px dashed ${this.pal.border}`,
        "border-radius": "12px",
        "box-sizing": "border-box",
      });
      const handle = el("div", {
        position: "absolute",
        left: "0px",
        top: "0px",
        width: "30px",
        height: "30px",
        background: this.pal.primary,
        "border-radius": "15px",
        cursor: "grab",
      });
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

  /** Dibuja el widget del proveedor (modo gateway). Si no carga, avisa al servidor para el failover. */
  private collectGateway(c: Challenge): Promise<unknown> {
    const { provider, siteKey, scriptUrl } = c.params;
    if (
      typeof provider !== "string" ||
      typeof siteKey !== "string" ||
      typeof scriptUrl !== "string"
    ) {
      return Promise.resolve({ unavailable: true });
    }
    return new Promise((resolve) => {
      const slot = el("div");
      this.box.replaceChildren(slot);
      const script = document.createElement("script");
      script.src = scriptUrl;
      script.async = true;
      script.onerror = (): void => {
        resolve({ unavailable: true });
      };
      script.onload = (): void => {
        const lib = (window as unknown as Record<string, unknown>)[
          provider === "recaptcha" ? "grecaptcha" : provider
        ];
        const render = (
          lib as { render?: (n: HTMLElement, o: Record<string, unknown>) => unknown } | undefined
        )?.render;
        if (render === undefined) {
          resolve({ unavailable: true });
          return;
        }
        render.call(lib, slot, {
          sitekey: siteKey,
          callback: (token: string): void => {
            resolve({ token });
          },
          "error-callback": (): void => {
            resolve({ unavailable: true });
          },
        });
      };
      document.head.append(script);
    });
  }
}
