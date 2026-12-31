import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseRetryAfter } from "./api";
import {
  DONE_TRANSITION_MS,
  FrameApp,
  parseFooter,
  parseMinVerifyingMs,
  type FrameConfig,
} from "./frame-app";

const PARENT = "https://app.example.com";

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("FrameApp", () => {
  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("resuelve un pow, canjea el ticket y entrega el token solo al origen del sitio", async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        calls.push(url);
        const body = JSON.parse(init.body as string) as Record<string, unknown>;
        if (url.endsWith("/issue")) {
          expect(body.host).toBe("app.example.com");
          return Promise.resolve(
            jsonResponse({
              challenge: "c1",
              kind: "pow",
              level: 0,
              expiresAt: 9e9,
              params: { seed: "s", bits: 6 },
            }),
          );
        }
        if (url.endsWith("/solve")) {
          expect((body.answer as { nonce: string }).nonce).toMatch(/^[0-9]+$/);
          return Promise.resolve(jsonResponse({ success: true, ticket: "tk" }));
        }
        return Promise.resolve(jsonResponse({ token: "gct1.x.y", expiresAt: 9e9 }));
      }),
    );
    const post = vi.fn();
    const parent = { postMessage: post } as unknown as Window;
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es" },
      parent,
      "https://captcha.example.com",
    );
    await app.run();
    expect(calls.map((c) => c.split("/").pop())).toEqual(["issue", "solve", "redeem"]);
    expect(post).toHaveBeenCalledWith(
      { ns: "guardian-captcha", type: "token", token: "gct1.x.y", expiresAt: 9e9 },
      PARENT,
    );
  });

  it("incluye el campo señuelo (vacío) y avisa error si el servidor rechaza", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.resolve(new Response("{}", { status: 404 }))),
    );
    const post = vi.fn();
    const parent = { postMessage: post } as unknown as Window;
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "en" },
      parent,
      "https://captcha.example.com",
    );
    expect(root.querySelector<HTMLInputElement>("input[name=website]")?.tabIndex).toBe(-1);
    await app.run();
    expect(post).toHaveBeenCalledWith(
      { ns: "guardian-captcha", type: "error", code: "failed" },
      PARENT,
    );
  });

  it("429 con Retry-After: avisa con el tiempo, informa rate-limited y reintenta solo al vencer", async () => {
    vi.useFakeTimers();
    try {
      let issues = 0;
      vi.stubGlobal(
        "fetch",
        vi.fn((url: string) => {
          if (url.endsWith("/issue")) {
            issues += 1;
            if (issues === 1) {
              return Promise.resolve(
                new Response("{}", { status: 429, headers: { "retry-after": "30" } }),
              );
            }
            return Promise.resolve(
              jsonResponse({
                challenge: "c1",
                kind: "bypass",
                level: 0,
                expiresAt: 9e9,
                params: {},
              }),
            );
          }
          if (url.endsWith("/solve"))
            return Promise.resolve(jsonResponse({ success: true, ticket: "t" }));
          return Promise.resolve(jsonResponse({ token: "gct1.x.y", expiresAt: 9e9 }));
        }),
      );
      const post = vi.fn();
      const root = document.createElement("div");
      const app = new FrameApp(
        root,
        { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es" },
        { postMessage: post } as unknown as Window,
        "https://captcha.example.com",
      );
      await app.run();
      expect(post).toHaveBeenCalledWith(
        { ns: "guardian-captcha", type: "error", code: "rate-limited" },
        PARENT,
      );
      expect(root.textContent).toContain("30 s");
      await vi.advanceTimersByTimeAsync(30_000);
      expect(issues).toBe(2);
      expect(post).toHaveBeenCalledWith(
        { ns: "guardian-captcha", type: "token", token: "gct1.x.y", expiresAt: 9e9 },
        PARENT,
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("Retry-After ausente o absurdo se acota (un minuto / una hora)", () => {
    expect(parseRetryAfter(null)).toBe(60);
    expect(parseRetryAfter("abc")).toBe(60);
    expect(parseRetryAfter("0")).toBe(1);
    expect(parseRetryAfter("999999")).toBe(3600);
    expect(parseRetryAfter("45")).toBe(45);
  });

  it("gateway-client-failover-denied: el servidor devuelve el gateway de nuevo y el widget lo sigue mostrando", async () => {
    const solved: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        const body = JSON.parse(init.body as string) as Record<string, unknown>;
        if (url.endsWith("/issue")) {
          return Promise.resolve(
            jsonResponse({
              challenge: "c1",
              kind: "gateway",
              level: 0,
              expiresAt: 9e9,
              params: {},
            }),
          );
        }
        solved.push(String(body.challenge));
        return Promise.resolve(
          jsonResponse({
            success: false,
            next: { challenge: "c2", kind: "gateway", level: 0, expiresAt: 9e9, params: {} },
          }),
        );
      }),
    );
    const post = vi.fn();
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "en" },
      { postMessage: post } as unknown as Window,
      "https://captcha.example.com",
    );
    await app.run();
    // 1.º gateway (c1) -> rechazo -> el siguiente es otro gateway (c2), nunca un desafío local
    expect(solved.slice(0, 2)).toEqual(["c1", "c2"]);
  });
});

describe("FrameApp: tarjeta verificando / completo", () => {
  const bypass = (): void => {
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) => {
        if (url.endsWith("/issue")) {
          return Promise.resolve(
            jsonResponse({ challenge: "c1", kind: "bypass", level: 0, expiresAt: 9e9, params: {} }),
          );
        }
        if (url.endsWith("/solve"))
          return Promise.resolve(jsonResponse({ success: true, ticket: "t" }));
        return Promise.resolve(jsonResponse({ token: "gct1.x.y", expiresAt: 9e9 }));
      }),
    );
  };
  const make = (cfg: Partial<FrameConfig> = {}) => {
    const post = vi.fn();
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es", ...cfg },
      { postMessage: post } as unknown as Window,
      "https://captcha.example.com",
    );
    const tokenSent = (): boolean =>
      post.mock.calls.some((c) => (c[0] as { type?: string }).type === "token");
    const status = (): Element | null => root.querySelector("[role=status]");
    return { app, root, post, tokenSent, status };
  };
  /** matchMedia simulado: `reduce` decide `prefers-reduced-motion`. */
  const media = (reduce: boolean): void => {
    vi.stubGlobal(
      "matchMedia",
      vi.fn((q: string) => ({ matches: reduce && q.includes("reduced-motion"), media: q })),
    );
  };
  let animate: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    animate = vi.fn(() => ({ cancel: vi.fn() }));
    Object.defineProperty(Element.prototype, "animate", { value: animate, configurable: true });
  });
  afterEach(() => {
    Reflect.deleteProperty(Element.prototype, "animate");
    vi.useRealTimers();
  });

  it("verificando: spinner aria-hidden y texto en una región aria-live; luego escudo y token", async () => {
    vi.useFakeTimers();
    media(false);
    bypass();
    const f = make({ minVerifyingMs: 800 });
    const running = f.app.run();
    await vi.advanceTimersByTimeAsync(100);
    expect(f.status()?.textContent).toBe("Verificando que no seas un robot");
    expect(f.status()?.getAttribute("aria-live")).toBe("polite");
    const spinner = f.root.querySelector("[data-gdn-spinner]");
    expect(spinner?.closest("[aria-hidden=true]")).not.toBeNull();
    expect(animate).toHaveBeenCalled();
    expect(f.tokenSent()).toBe(false);
    // el mínimo visible retiene la UI y el token
    await vi.advanceTimersByTimeAsync(600);
    expect(f.tokenSent()).toBe(false);
    expect(f.root.querySelector("[data-gdn-icon=shield]")).toBeNull();
    await vi.advanceTimersByTimeAsync(150);
    // completo: escudo con check (SVG en línea), misma región aria-live, el token llega al terminar
    const region = f.status();
    expect(region?.textContent).toBe("Verificación completa");
    const shield = f.root.querySelector("[data-gdn-icon=shield]");
    expect(shield?.namespaceURI).toBe("http://www.w3.org/2000/svg");
    expect(shield?.closest("[aria-hidden=true]")).not.toBeNull();
    expect(f.root.querySelector("[data-gdn-check]")?.getAttribute("pathLength")).toBe("1");
    expect(f.tokenSent()).toBe(false);
    await vi.advanceTimersByTimeAsync(DONE_TRANSITION_MS);
    await running;
    expect(f.tokenSent()).toBe(true);
  });

  it("sin mínimo ni animación disponible, el token sale enseguida", async () => {
    Reflect.deleteProperty(Element.prototype, "animate");
    bypass();
    const f = make({ minVerifyingMs: 0, locale: "en" });
    await f.app.run();
    expect(f.tokenSent()).toBe(true);
    expect(f.status()?.textContent).toBe("Verification complete");
  });

  it("reduced-motion: sin animación del spinner ni del check, pero el mínimo se mantiene", async () => {
    vi.useFakeTimers();
    media(true);
    bypass();
    const f = make({ minVerifyingMs: 500, locale: "pt" });
    const running = f.app.run();
    await vi.advanceTimersByTimeAsync(100);
    expect(f.status()?.textContent).toBe("Verificando que você não é um robô");
    expect(f.tokenSent()).toBe(false);
    await vi.advanceTimersByTimeAsync(450);
    await running;
    // cambio directo: el token sale apenas vence el mínimo, sin esperar la transición
    expect(f.tokenSent()).toBe(true);
    expect(f.status()?.textContent).toBe("Verificação concluída");
    expect(animate).not.toHaveBeenCalled();
  });

  it("modo invisible: sin UI ni mínimo (el token sale enseguida)", async () => {
    bypass();
    const f = make({ minVerifyingMs: 3000, mode: "invisible" });
    await f.app.run();
    expect(f.tokenSent()).toBe(true);
    expect(f.status()).toBeNull();
  });

  it("pie: texto plano y enlace con target _blank y rel noopener noreferrer", async () => {
    Reflect.deleteProperty(Element.prototype, "animate");
    bypass();
    const f = make({
      footer: {
        text: "Protegido por <b>Example</b>",
        linkText: "Privacidad",
        linkUrl: "https://example.com/privacidad",
      },
    });
    await f.app.run();
    // `<` en el texto: el frame lo rechaza (defensa en profundidad); con texto válido se muestra
    expect(f.root.querySelector("[data-gdn-footer]")).toBeNull();
    const g = make({
      footer: {
        text: "Protegido por Example",
        linkText: "Privacidad",
        linkUrl: "https://example.com/p",
      },
    });
    await g.app.run();
    const footer = g.root.querySelector("[data-gdn-footer]");
    expect(footer?.textContent).toBe("Protegido por Example \u00b7 Privacidad");
    const link = footer?.querySelector("a");
    expect(link?.getAttribute("href")).toBe("https://example.com/p");
    expect(link?.target).toBe("_blank");
    expect(link?.rel).toBe("noopener noreferrer");
    expect(footer?.querySelector("b")).toBeNull();
  });

  it("pie que no entra en el alto del iframe: pide resize al padre", async () => {
    Reflect.deleteProperty(Element.prototype, "animate");
    bypass();
    Object.defineProperty(document.documentElement, "scrollHeight", {
      value: 96,
      configurable: true,
    });
    vi.stubGlobal("innerHeight", 70);
    try {
      const f = make({ footer: { text: "Protegido por Example" } });
      await f.app.run();
      expect(f.post).toHaveBeenCalledWith(
        { ns: "guardian-captcha", type: "resize", height: 96 },
        PARENT,
      );
      // sin pie no se pide nada
      const g = make();
      await g.app.run();
      expect(g.post.mock.calls.some((c) => (c[0] as { type?: string }).type === "resize")).toBe(
        false,
      );
    } finally {
      Reflect.deleteProperty(document.documentElement, "scrollHeight");
    }
  });

  it("parseFooter: solo texto plano acotado y enlaces https sin credenciales", () => {
    expect(parseFooter({ text: "Hola" })).toEqual({ text: "Hola" });
    expect(parseFooter({ text: "" })).toBeUndefined();
    expect(parseFooter({ text: "x".repeat(61) })).toBeUndefined();
    expect(parseFooter({ text: "a\nb" })).toBeUndefined();
    expect(parseFooter({ text: "T", linkText: "L", linkUrl: "javascript:alert(1)" })).toEqual({
      text: "T",
    });
    expect(parseFooter({ text: "T", linkText: "L", linkUrl: "http://example.com" })).toEqual({
      text: "T",
    });
    expect(parseFooter({ text: "T", linkText: "L", linkUrl: "https://u:p@example.com" })).toEqual({
      text: "T",
    });
    expect(parseFooter({ text: "T", linkUrl: "https://example.com/" })).toEqual({ text: "T" });
  });

  it("parseMinVerifyingMs: entero 0..3000; otra cosa, el default 800", () => {
    expect(parseMinVerifyingMs("0")).toBe(0);
    expect(parseMinVerifyingMs("3000")).toBe(3000);
    expect(parseMinVerifyingMs("3001")).toBe(800);
    expect(parseMinVerifyingMs("-1")).toBe(800);
    expect(parseMinVerifyingMs(undefined)).toBe(800);
  });

  it("idioma: un locale que el widget no muestra cae al defaultLocale del sitio, no a inglés", async () => {
    bypass();
    const f = make({ locale: "fr", fallbackLocale: "es" });
    await f.app.run();
    expect(f.status()?.textContent).toBe("Verificación completa");
    const issueBody = JSON.parse(
      ((fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[1] as RequestInit)
        .body as string,
    ) as { locale?: string };
    expect(issueBody.locale).toBe("fr");
    const g = make({ locale: "es-PY" });
    await g.app.run();
    expect(g.status()?.textContent).toBe("Verificación completa");
  });
});
