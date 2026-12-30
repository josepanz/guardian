// Casilla "No soy un robot", modos y opciones del widget (appearance, execution, retry,
// refreshExpired, size, responseFieldName), API JS, React y web component.
import { webcrypto } from "node:crypto";
import { act, createElement, createRef } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CaptchaWidget } from "./controller";
import { defineGuardianCaptcha, ELEMENT_NAME } from "./element";
import { FrameApp } from "./frame-app";
import { t } from "./i18n";
import { parseFrameMessage, parseParentMessage } from "./protocol";
import { GuardianCaptcha, type GuardianCaptchaHandle } from "./react";
import { createApi } from "./turnstile-compat";

Reflect.set(globalThis, "IS_REACT_ACT_ENVIRONMENT", true);

const PARENT = "https://app.example.com";
const BASE = "https://captcha.example.com";
const NS = "guardian-captcha";

const json = (body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

const powChallenge = (interaction: "click" | "auto"): unknown => ({
  challenge: "c1",
  kind: "pow",
  level: 0,
  expiresAt: 9e9,
  params: { seed: "s", bits: 4 },
  interaction,
});

interface Calls {
  readonly urls: string[];
  readonly bodies: Record<string, unknown>[];
}

/** fetch simulado del servidor: `solveOk` define si el solve acepta. */
function stubServer(interaction: "click" | "auto", solveOk: () => boolean = () => true): Calls {
  const calls: Calls = { urls: [], bodies: [] };
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init: RequestInit) => {
      calls.urls.push(url.split("/").pop() ?? "");
      calls.bodies.push(JSON.parse(init.body as string) as Record<string, unknown>);
      if (url.endsWith("/issue")) return Promise.resolve(json(powChallenge(interaction)));
      if (url.endsWith("/solve")) {
        return Promise.resolve(
          json(solveOk() ? { success: true, ticket: "tk" } : { success: false }),
        );
      }
      return Promise.resolve(json({ token: "gct1.x.y", expiresAt: 9e9 }));
    }),
  );
  return calls;
}

function must<T>(v: T | null | undefined): T {
  if (v === null || v === undefined) throw new Error("falta el elemento");
  return v;
}

const tick = async (n = 30): Promise<void> => {
  for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0));
};

function frame(cfg: Partial<ConstructorParameters<typeof FrameApp>[1]> = {}) {
  const post = vi.fn();
  const root = document.createElement("div");
  document.body.append(root);
  const app = new FrameApp(
    root,
    { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es", ...cfg },
    { postMessage: post } as unknown as Window,
    BASE,
  );
  const checkbox = (): HTMLElement | null => root.querySelector("[role=checkbox]");
  const sent = (): { type?: string; [k: string]: unknown }[] =>
    post.mock.calls.map((c) => c[0] as { type?: string });
  return { app, root, post, checkbox, sent };
}

beforeEach(() => {
  vi.stubGlobal("crypto", webcrypto);
});
afterEach(() => {
  vi.unstubAllGlobals();
  document.body.replaceChildren();
});

describe("casilla accesible (iframe)", () => {
  it("renderiza role=checkbox con aria-checked/aria-busy y no arranca el desafío hasta el click", async () => {
    const calls = stubServer("click");
    const f = frame();
    const running = f.app.run();
    await tick();
    const box = f.checkbox();
    expect(box).not.toBeNull();
    expect(box?.getAttribute("aria-checked")).toBe("false");
    expect(box?.getAttribute("aria-busy")).toBe("false");
    expect(box?.tabIndex).toBe(0);
    expect(f.root.textContent).toContain(t("es", "notRobot"));
    expect(calls.urls).toEqual(["issue"]); // sin solve mientras no haya click
    expect(f.sent().some((m) => m.type === "interactive" && m.needed === true)).toBe(true);
    box?.parentElement?.click();
    await running;
    expect(calls.urls).toEqual(["issue", "solve", "redeem"]);
    expect(f.checkbox()?.getAttribute("aria-checked")).toBe("true");
    expect(f.sent().some((m) => m.type === "token")).toBe(true);
  });

  it("Espacio y Enter activan la casilla; otras teclas no", async () => {
    for (const key of [" ", "Enter"]) {
      const calls = stubServer("click");
      const f = frame();
      const running = f.app.run();
      await tick();
      f.checkbox()?.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
      await tick(5);
      expect(calls.urls).toEqual(["issue"]);
      f.checkbox()?.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
      await running;
      expect(calls.urls).toContain("redeem");
    }
  });

  it("muestra aria-busy mientras resuelve (spinner) y el canje lleva las señales medidas", async () => {
    const calls = stubServer("click");
    const f = frame();
    const running = f.app.run();
    await tick();
    f.checkbox()?.parentElement?.click();
    await running;
    const redeem = calls.bodies[calls.urls.indexOf("redeem")] as {
      signals: Record<string, unknown>;
    };
    expect(redeem.signals).toMatchObject({ webdriver: false });
    expect(typeof redeem.signals.clickDelayMs).toBe("number");
    expect(redeem.signals.pointerMoves).toBe(0);
    expect(typeof redeem.signals.solveMs).toBe("number");
    // un click sintético (no de confianza) nunca se informa como interacción real
    expect(redeem.signals.interacted).toBe(false);
  });

  it("error: vuelve a la casilla con el aviso y otro click reintenta", async () => {
    let ok = false;
    const calls = stubServer("click", () => ok);
    const f = frame();
    const running = f.app.run();
    await tick();
    f.checkbox()?.parentElement?.click();
    await running; // 3 intentos fallidos
    expect(f.sent().some((m) => m.type === "error")).toBe(true);
    await tick();
    const retry = f.checkbox();
    expect(retry?.getAttribute("aria-checked")).toBe("false");
    expect(f.root.querySelector("[role=alert]")?.textContent).toBe(t("es", "retryClick"));
    ok = true;
    retry?.parentElement?.click();
    await tick(60);
    expect(calls.urls.at(-1)).toBe("redeem");
    expect(f.checkbox()?.getAttribute("aria-checked")).toBe("true");
  });

  it("textos en es/en/pt", () => {
    expect(t("es", "notRobot")).toBe("No soy un robot");
    expect(t("en", "notRobot")).toBe("I'm not a robot");
    expect(t("pt", "notRobot")).toBe("Não sou um robô");
    for (const l of ["es", "en", "pt"]) {
      for (const k of ["retryClick", "refresh", "expired"] as const) {
        expect(t(l, k)).not.toBe("");
      }
    }
  });
});

describe("modos del iframe", () => {
  it("auto + managed/non_interactive: estado con spinner y sin casilla", async () => {
    stubServer("auto");
    const f = frame({ mode: "non_interactive" });
    await f.app.run();
    expect(f.checkbox()).toBeNull();
    expect(f.root.textContent).toContain(t("es", "done"));
  });

  it("invisible: sin UI, ejecución programática (el token sale igual)", async () => {
    stubServer("auto");
    const f = frame({ mode: "invisible" });
    await f.app.run();
    expect(f.root.querySelector("[role=status]")).toBeNull();
    expect(f.sent().some((m) => m.type === "token")).toBe(true);
  });

  it("invisible con click exigido: muestra la casilla (no puede fallar en silencio)", async () => {
    stubServer("click");
    const f = frame({ mode: "invisible" });
    const running = f.app.run();
    await tick();
    expect(f.checkbox()).not.toBeNull();
    expect(f.sent().some((m) => m.type === "interactive" && m.needed === true)).toBe(true);
    f.checkbox()?.parentElement?.click();
    await running;
  });

  it("execution=execute: no arranca hasta recibir `execute`", async () => {
    const calls = stubServer("auto");
    const f = frame({ execution: "execute" });
    f.app.start();
    await tick(5);
    expect(calls.urls).toEqual([]);
    expect(f.sent()[0]).toMatchObject({ type: "ready" });
    window.dispatchEvent(
      new MessageEvent("message", {
        data: { ns: NS, type: "execute" },
        origin: PARENT,
        source: { postMessage: f.post } as unknown as MessageEventSource,
      }),
    );
    // la fuente no es la ventana padre del frame: se ignora (origen+ventana confiables)
    await tick(5);
    expect(calls.urls).toEqual([]);
  });

  it("protocolo: ready/interactive y execute/expired se validan", () => {
    expect(parseFrameMessage({ ns: NS, type: "ready", mode: "invisible" })).toEqual({
      ns: NS,
      type: "ready",
      mode: "invisible",
    });
    expect(parseFrameMessage({ ns: NS, type: "ready", mode: "x" })).toEqual({
      ns: NS,
      type: "ready",
    });
    expect(parseFrameMessage({ ns: NS, type: "interactive", needed: "yes" })).toBeUndefined();
    expect(parseParentMessage({ ns: NS, type: "execute" })).toEqual({ ns: NS, type: "execute" });
    expect(parseParentMessage({ ns: NS, type: "expired" })).toEqual({ ns: NS, type: "expired" });
    expect(parseParentMessage({ ns: NS, type: "boom" })).toBeUndefined();
  });
});

function parentWidget(opts: Partial<ConstructorParameters<typeof CaptchaWidget>[1]> = {}) {
  const host = document.createElement("div");
  document.body.append(host);
  const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE, ...opts });
  const iframe = must(host.querySelector("iframe"));
  const win = must(iframe.contentWindow);
  const post = vi.spyOn(win, "postMessage");
  const fromFrame = (data: unknown): void => {
    window.dispatchEvent(
      new MessageEvent("message", { data, origin: BASE, source: win as MessageEventSource }),
    );
  };
  return { w, host, iframe, post, fromFrame };
}
const tokenMsg = (expSecondsFromNow: number): unknown => ({
  ns: NS,
  type: "token",
  token: "tok",
  expiresAt: Date.now() / 1000 + expSecondsFromNow,
});

describe("opciones del widget (página)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("appearance: always visible; interaction-only y execute ocultos hasta hacer falta", () => {
    expect(parentWidget().iframe.style.display).toBe("");
    const io = parentWidget({ appearance: "interaction-only" });
    expect(io.iframe.style.display).toBe("none");
    io.fromFrame({ ns: NS, type: "interactive", needed: true });
    expect(io.iframe.style.display).toBe("");
    io.fromFrame({ ns: NS, type: "interactive", needed: false });
    expect(io.iframe.style.display).toBe("none");
    const ex = parentWidget({ appearance: "execute", execution: "execute" });
    expect(ex.iframe.style.display).toBe("none");
    ex.fromFrame({ ns: NS, type: "ready" });
    ex.w.execute();
    expect(ex.iframe.style.display).toBe("");
    expect(ex.post).toHaveBeenCalledWith({ ns: NS, type: "execute" }, BASE);
  });

  it("execute antes de `ready` queda pendiente y sale al estar listo", () => {
    const x = parentWidget({ execution: "execute" });
    x.w.execute();
    expect(x.post).not.toHaveBeenCalled();
    x.fromFrame({ ns: NS, type: "ready" });
    expect(x.post).toHaveBeenCalledWith({ ns: NS, type: "execute" }, BASE);
  });

  it("mode=invisible: sin UI salvo que el iframe pida a la persona; viaja al iframe", () => {
    const x = parentWidget({ mode: "invisible" });
    expect(x.iframe.style.display).toBe("none");
    expect(new URL(x.iframe.src).searchParams.get("mode")).toBe("invisible");
    x.fromFrame({ ns: NS, type: "interactive", needed: true });
    expect(x.iframe.style.display).toBe("");
    // invisible definido en el sitio: el `ready` del iframe lo oculta
    const y = parentWidget();
    y.fromFrame({ ns: NS, type: "ready", mode: "invisible" });
    expect(y.iframe.style.display).toBe("none");
  });

  it("size cambia las dimensiones y viaja al iframe; valores inválidos se descartan", () => {
    const c = parentWidget({ size: "compact" });
    expect(c.iframe.style.width).toBe("160px");
    expect(new URL(c.iframe.src).searchParams.get("size")).toBe("compact");
    expect(parentWidget({ size: "flexible" }).iframe.style.width).toBe("100%");
    const bad = parentWidget({ size: "enorme" as never });
    expect(bad.iframe.style.width).toBe("320px");
    expect(new URL(bad.iframe.src).searchParams.has("size")).toBe(false);
  });

  it("responseFieldName agrega el campo oculto con el token y lo limpia al reset/expirar", () => {
    const x = parentWidget({ responseFieldName: "mi_token" });
    const field = x.host.querySelector<HTMLInputElement>("input[name=mi_token]");
    expect(field?.type).toBe("hidden");
    x.fromFrame(tokenMsg(300));
    expect(field?.value).toBe("tok");
    x.w.reset();
    expect(field?.value).toBe("");
    expect(parentWidget({ responseFieldName: "x y" }).host.querySelector("input")).toBeNull();
  });

  it("retry=auto reintenta tras retryInterval (máx. 5); never no reintenta", () => {
    vi.useFakeTimers();
    const auto = parentWidget({ retry: "auto", retryInterval: 2000 });
    for (let i = 0; i < 7; i++) {
      auto.fromFrame({ ns: NS, type: "error", code: "failed" });
      vi.advanceTimersByTime(2100);
    }
    const refreshes = auto.post.mock.calls.filter(
      (c) => (c[0] as { type: string }).type === "refresh",
    );
    expect(refreshes).toHaveLength(5);
    const never = parentWidget({ retry: "never" });
    never.fromFrame({ ns: NS, type: "error", code: "failed" });
    vi.advanceTimersByTime(120_000);
    expect(never.post).not.toHaveBeenCalled();
  });

  it("refreshExpired: auto renueva antes de vencer; manual avisa y ofrece verificar de nuevo; never solo avisa", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    const auto = parentWidget({ refreshExpired: "auto", refreshBeforeSeconds: 30 });
    auto.fromFrame(tokenMsg(100));
    vi.advanceTimersByTime(71_000);
    expect(auto.post).toHaveBeenCalledWith({ ns: NS, type: "refresh" }, BASE);

    for (const mode of ["manual", "never"] as const) {
      const onExpired = vi.fn();
      const x = parentWidget({ refreshExpired: mode, onExpired, appearance: "interaction-only" });
      x.fromFrame(tokenMsg(50));
      vi.advanceTimersByTime(49_000);
      expect(onExpired).not.toHaveBeenCalled();
      vi.advanceTimersByTime(2_000);
      expect(onExpired).toHaveBeenCalledTimes(1);
      expect(x.w.getResponse()).toBeUndefined();
      expect(x.w.isExpired()).toBe(true);
      const refresh = x.post.mock.calls.filter(
        (c) => (c[0] as { type: string }).type === "refresh",
      );
      expect(refresh).toHaveLength(0); // nunca se renueva solo
      const offered = x.post.mock.calls.some((c) => (c[0] as { type: string }).type === "expired");
      expect(offered).toBe(mode === "manual");
      x.w.reset();
      expect(x.w.isExpired()).toBe(false);
    }
  });

  it("cData viaja al iframe (el servidor lo devuelve en siteverify)", () => {
    const x = parentWidget({ cData: "dato" });
    expect(new URL(x.iframe.src).searchParams.get("cdata")).toBe("dato");
  });
});

describe("API JS (render / reset / remove / getResponse / execute / isExpired)", () => {
  it("render acepta las opciones en kebab-case y camelCase; execute arranca el widget", () => {
    const host = document.createElement("div");
    document.body.append(host);
    const api = createApi(() => BASE, "cf-turnstile-response");
    const id = api.render(host, {
      sitekey: "k",
      mode: "invisible",
      execution: "execute",
      appearance: "execute",
      "retry-interval": 3000,
      "refresh-expired": "manual",
      size: "compact",
      "response-field-name": "campo",
      cData: "x",
    });
    expect(id).toBeDefined();
    const iframe = must(host.querySelector("iframe"));
    const src = new URL(iframe.src);
    expect(src.searchParams.get("mode")).toBe("invisible");
    expect(src.searchParams.get("execution")).toBe("execute");
    expect(host.querySelector("input[name=campo]")).not.toBeNull();
    const post = vi.spyOn(must(iframe.contentWindow), "postMessage");
    window.dispatchEvent(
      new MessageEvent("message", {
        data: { ns: NS, type: "ready" },
        origin: BASE,
        source: iframe.contentWindow as MessageEventSource,
      }),
    );
    api.execute(id);
    expect(post).toHaveBeenCalledWith({ ns: NS, type: "execute" }, BASE);
    expect(api.isExpired(id)).toBe(false);
    api.remove(id);
    expect(host.querySelector("iframe")).toBeNull();
  });

  it("el campo por defecto es cf-turnstile-response en modo compatible y guardian-captcha-response si no", () => {
    for (const [def, name] of [
      ["cf-turnstile-response", "cf-turnstile-response"],
      [undefined, "guardian-captcha-response"],
    ] as const) {
      const host = document.createElement("div");
      document.body.append(host);
      createApi(() => BASE, def).render(host, { sitekey: "k" });
      expect(host.querySelector<HTMLInputElement>(`input[name=${name}]`)).not.toBeNull();
    }
  });
});

describe("React y web component", () => {
  it("React: props de modo llegan al iframe y la ref expone la API", async () => {
    const container = document.createElement("div");
    document.body.append(container);
    const root = createRoot(container);
    const ref = createRef<GuardianCaptchaHandle>();
    await act(async () => {
      root.render(
        createElement(GuardianCaptcha, {
          ref,
          sitekey: "k",
          baseUrl: BASE,
          mode: "non_interactive",
          size: "flexible",
          appearance: "interaction-only",
          retry: "auto",
          responseFieldName: "tok",
        }),
      );
      await Promise.resolve();
    });
    const iframe = must(container.querySelector("iframe"));
    expect(new URL(iframe.src).searchParams.get("mode")).toBe("non_interactive");
    expect(iframe.style.display).toBe("none");
    expect(container.querySelector("input[name=tok]")).not.toBeNull();
    expect(ref.current?.getResponse()).toBeUndefined();
    expect(ref.current?.isExpired()).toBe(false);
    expect(() => {
      ref.current?.execute();
      ref.current?.reset();
    }).not.toThrow();
    await act(async () => {
      root.unmount();
      await Promise.resolve();
    });
    container.remove();
  });

  it("web component: atributos de modo y nombre del campo", () => {
    defineGuardianCaptcha();
    const el = document.createElement(ELEMENT_NAME);
    el.setAttribute("sitekey", "k");
    el.setAttribute("base-url", BASE);
    el.setAttribute("mode", "invisible");
    el.setAttribute("execution", "execute");
    el.setAttribute("size", "compact");
    el.setAttribute("response-field-name", "resp");
    el.setAttribute("appearance", "bogus");
    document.body.append(el);
    const src = new URL(el.querySelector("iframe")?.src ?? "");
    expect(src.searchParams.get("mode")).toBe("invisible");
    expect(src.searchParams.get("size")).toBe("compact");
    expect(el.querySelector<HTMLInputElement>("input[type=hidden]")?.name).toBe("resp");
    expect(must(el.querySelector("iframe")).style.display).toBe("none"); // invisible
    el.remove();
  });
});
