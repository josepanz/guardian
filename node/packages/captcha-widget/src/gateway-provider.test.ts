import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { webcrypto } from "node:crypto";
import { FrameApp } from "./frame-app";
import { providerParamsOf, runProvider, type ProviderParams } from "./gateway-provider";

const PARAMS: ProviderParams = {
  provider: "turnstile",
  siteKey: "0xPUBLICA",
  scriptUrl: "https://challenges.example.com/api.js",
  action: "guardian-captcha",
  cdata: "cid-123",
};

/** Documento doble: captura el <script> en vez de cargarlo, para dispararle load/error a mano. */
function harness(): {
  doc: Document;
  script: () => HTMLScriptElement;
  win: Record<string, unknown>;
} {
  let captured: HTMLScriptElement | undefined;
  const doc = {
    createElement: (tag: string) => document.createElement(tag),
    head: {
      append: (node: HTMLScriptElement) => {
        captured = node;
      },
    },
  } as unknown as Document;
  const win: Record<string, unknown> = {};
  return {
    doc,
    win,
    script: () => {
      if (captured === undefined) throw new Error("script no insertado");
      return captured;
    },
  };
}

describe("runProvider (modo gateway)", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const run = (h: ReturnType<typeof harness>, params = PARAMS, timeoutMs?: number) =>
    runProvider(document.createElement("div"), params, {
      doc: h.doc,
      win: h.win as unknown as Window,
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    });

  it("entrega el token y renderiza Turnstile con la acción fija y cData = id del desafío", async () => {
    const h = harness();
    const render = vi.fn((_n: unknown, o: Record<string, unknown>) => {
      (o.callback as (t: string) => void)("tok-1");
    });
    h.win.turnstile = { render };
    const result = run(h);
    h.script().onload?.(new Event("load"));
    expect(await result).toEqual({ token: "tok-1" });
    expect(render.mock.calls[0]?.[1]).toMatchObject({
      sitekey: "0xPUBLICA",
      action: "guardian-captcha",
      cData: "cid-123",
    });
  });

  it("hCaptcha y reCAPTCHA no reciben action ni cData", async () => {
    for (const [provider, global] of [
      ["hcaptcha", "hcaptcha"],
      ["recaptcha", "grecaptcha"],
    ] as const) {
      const h = harness();
      const render = vi.fn((_n: unknown, o: Record<string, unknown>) => {
        (o.callback as (t: string) => void)("t");
      });
      h.win[global] = { render };
      const result = run(h, { ...PARAMS, provider });
      h.script().onload?.(new Event("load"));
      await result;
      expect(render.mock.calls[0]?.[1]).not.toHaveProperty("action");
      expect(render.mock.calls[0]?.[1]).not.toHaveProperty("cData");
    }
  });

  it.each([
    ["turnstile", "turnstile-load-failed"],
    ["hcaptcha", "hcaptcha-load-failed"],
    ["recaptcha", "recaptcha-load-failed"],
  ])("el script de %s no carga: %s", async (provider, reason) => {
    const h = harness();
    const result = run(h, { ...PARAMS, provider });
    h.script().onerror?.(new Event("error"));
    expect(await result).toEqual({ unavailable: true, providerFailed: reason });
  });

  it("error del proveedor, token vencido, librería ausente y render que lanza", async () => {
    const h1 = harness();
    h1.win.turnstile = {
      render: (_n: unknown, o: Record<string, unknown>) => {
        (o["error-callback"] as () => void)();
      },
    };
    const r1 = run(h1);
    h1.script().onload?.(new Event("load"));
    expect(await r1).toEqual({ unavailable: true, providerFailed: "provider-error" });

    const h2 = harness();
    h2.win.turnstile = {
      render: (_n: unknown, o: Record<string, unknown>) => {
        (o["expired-callback"] as () => void)();
      },
    };
    const r2 = run(h2);
    h2.script().onload?.(new Event("load"));
    expect(await r2).toEqual({ unavailable: true, providerFailed: "provider-expired" });

    const h3 = harness();
    const r3 = run(h3);
    h3.script().onload?.(new Event("load"));
    expect(await r3).toEqual({ unavailable: true, providerFailed: "provider-error" });

    const h4 = harness();
    h4.win.turnstile = {
      render: () => {
        throw new Error("boom");
      },
    };
    const r4 = run(h4);
    h4.script().onload?.(new Event("load"));
    expect(await r4).toEqual({ unavailable: true, providerFailed: "provider-error" });
  });

  it("si el script no termina de cargar a tiempo: host-unavailable; cargado, la persona no tiene plazo", async () => {
    const hung = harness();
    const r = run(hung, PARAMS, 5000);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await r).toEqual({ unavailable: true, providerFailed: "host-unavailable" });

    const slow = harness();
    slow.win.turnstile = { render: () => undefined };
    const s = run(slow, PARAMS, 5000);
    slow.script().onload?.(new Event("load"));
    await vi.advanceTimersByTimeAsync(60_000);
    let settled = false;
    void s.then(() => {
      settled = true;
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(settled).toBe(false);
  });

  it("solo el primer resultado cuenta", async () => {
    const h = harness();
    h.win.turnstile = {
      render: (_n: unknown, o: Record<string, unknown>) => {
        (o.callback as (t: string) => void)("primero");
        (o["error-callback"] as () => void)();
      },
    };
    const result = run(h);
    h.script().onload?.(new Event("load"));
    expect(await result).toEqual({ token: "primero" });
  });

  it("providerParamsOf exige texto en lo imprescindible y toma action/cdata si vienen", () => {
    expect(providerParamsOf({ provider: "turnstile", siteKey: "k" })).toBeUndefined();
    expect(providerParamsOf({ provider: 1, siteKey: "k", scriptUrl: "u" })).toBeUndefined();
    expect(
      providerParamsOf({
        provider: "turnstile",
        siteKey: "k",
        scriptUrl: "u",
        action: "a",
        cdata: 3,
      }),
    ).toEqual({ provider: "turnstile", siteKey: "k", scriptUrl: "u", action: "a" });
  });
});

describe("FrameApp: el fallo del proveedor viaja en solve (providerFailed)", () => {
  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("con parámetros inválidos del gateway informa provider-error junto con unavailable", async () => {
    const answers: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        const body = JSON.parse(init.body as string) as Record<string, unknown>;
        const json = (b: unknown): Response =>
          new Response(JSON.stringify(b), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        if (url.endsWith("/issue")) {
          return Promise.resolve(
            json({ challenge: "c1", kind: "gateway", level: 0, expiresAt: 9e9, params: {} }),
          );
        }
        answers.push(body.answer);
        return Promise.resolve(json({ success: false }));
      }),
    );
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: "https://app.example.com", action: "login", locale: "es" },
      { postMessage: vi.fn() } as unknown as Window,
      "https://captcha.example.com",
    );
    await app.run();
    expect(answers[0]).toEqual({ unavailable: true, providerFailed: "provider-error" });
  });
});
