import { afterEach, describe, expect, it, vi } from "vitest";
import { CaptchaWidget, PROVIDER_SUCCESS_HOLD_MS } from "./controller";
import { hostFixture, resetDom } from "./test/host-fixtures";
import { isKnownScript, renderHostProvider } from "./host-provider";
import { callGlobal, implicitParams } from "./implicit";
import { parseProviderRender, parseProviderReply, type ProviderRenderMessage } from "./protocol";
import { createApi } from "./turnstile-compat";

const { BASE, TURNSTILE, request, fakeTurnstile, setup } = hostFixture;

afterEach(() => {
  resetDom();
  vi.useRealTimers();
});

describe("protocolo del proveedor en la página host", () => {
  it("acepta solo cadenas de 1 a 2048 y proveedores conocidos", () => {
    expect(parseProviderRender(request)).toEqual(request);
    for (const bad of [
      { ...request, id: "" },
      { ...request, siteKey: "x".repeat(2049) },
      { ...request, provider: "otro" },
      { ...request, scriptUrl: 3 },
      { ...request, action: "" },
      { ...request, type: "provider-render" },
      null,
    ]) {
      expect(parseProviderRender(bad)).toBeUndefined();
    }
    const id = "a";
    expect(parseProviderReply({ type: "guardian-captcha:provider-ack", id })).toBeDefined();
    expect(
      parseProviderReply({ type: "guardian-captcha:provider-token", id, token: "t" }),
    ).toBeDefined();
    expect(
      parseProviderReply({ type: "guardian-captcha:provider-token", id, token: "t".repeat(2049) }),
    ).toBeUndefined();
    expect(
      parseProviderReply({ type: "guardian-captcha:provider-error", id, code: "otro" }),
    ).toBeUndefined();
  });

  it("solo carga los scripts oficiales", () => {
    expect(isKnownScript("turnstile", TURNSTILE)).toBe(true);
    expect(isKnownScript("turnstile", "https://evil.example.com/turnstile/v0/api.js")).toBe(false);
    expect(isKnownScript("hcaptcha", TURNSTILE)).toBe(false);
    expect(isKnownScript("turnstile", "no es url")).toBe(false);
  });
});

describe("widget con providerRender host", () => {
  it("ignora pedidos de otro origen o de otra ventana", () => {
    const h = setup();
    h.fromFrame(request, "https://evil.example.com");
    h.fromFrame(request, BASE, window);
    expect(h.sent).toEqual([]);
    expect(document.querySelector(".gdn-provider")).toBeNull();
  });

  it("confirma, dibuja junto al iframe, lo oculta y responde al origen del captcha", async () => {
    const h = setup();
    const lib = fakeTurnstile();
    h.fromFrame(request);
    expect(h.sent[0]).toEqual([{ type: "guardian-captcha:provider-ack", id: "w-1" }, BASE]);
    expect(h.iframe.style.display).toBe("none");
    await vi.waitFor(() => {
      expect(lib.render).toHaveBeenCalledTimes(1);
    });
    expect(lib.options()).toMatchObject({ sitekey: "sk", action: "a", cData: "cid" });
    lib.options().callback("tok");
    expect(h.sent[1]).toEqual([
      { type: "guardian-captcha:provider-token", id: "w-1", token: "tok" },
      BASE,
    ]);
    expect(h.sent.every(([, origin]) => origin === BASE)).toBe(true);
  });

  it("el appearance del servidor manda: retiene el éxito antes de retirarlo", async () => {
    const h = setup({ appearance: "interaction-only" });
    const lib = fakeTurnstile();
    h.fromFrame({ ...request, appearance: "always" });
    await vi.waitFor(() => {
      expect(lib.render).toHaveBeenCalled();
    });
    expect(lib.options().appearance).toBe("always");
    vi.useFakeTimers();
    lib.options().callback("tok");
    vi.advanceTimersByTime(PROVIDER_SUCCESS_HOLD_MS - 1);
    expect(document.querySelector(".gdn-provider")).not.toBeNull();
    vi.advanceTimersByTime(1);
    expect(document.querySelector(".gdn-provider")).toBeNull();
    expect(lib.remove).toHaveBeenCalledWith("p-1");
    expect(h.iframe.style.display).toBe("none");
  });

  it("reset y remove quitan el widget del proveedor", async () => {
    const h = setup();
    const lib = fakeTurnstile();
    h.fromFrame(request);
    await vi.waitFor(() => {
      expect(lib.render).toHaveBeenCalledTimes(1);
    });
    h.widget.reset();
    expect(document.querySelector(".gdn-provider")).toBeNull();
    expect(h.iframe.style.display).toBe("");
    h.fromFrame(request);
    await vi.waitFor(() => {
      expect(lib.render).toHaveBeenCalledTimes(2);
    });
    h.widget.remove();
    expect(lib.remove).toHaveBeenCalledTimes(2);
    expect(document.querySelector(".gdn-provider")).toBeNull();
    // Un aviso tardío del proveedor no responde nada.
    const before = h.sent.length;
    lib.options().callback("tarde");
    expect(h.sent.length).toBe(before);
  });

  it.each([
    ["error-callback", "provider-error"],
    ["expired-callback", "provider-expired"],
  ] as const)("%s devuelve %s al iframe y lo vuelve a mostrar", async (callback, code) => {
    const h = setup();
    const lib = fakeTurnstile();
    h.fromFrame(request);
    await vi.waitFor(() => {
      expect(lib.render).toHaveBeenCalled();
    });
    lib.options()[callback]();
    expect(h.sent[1]).toEqual([{ type: "guardian-captcha:provider-error", id: "w-1", code }, BASE]);
    expect(h.iframe.style.display).toBe("");
  });
});

describe("carga del script del proveedor", () => {
  const load = (provider: "turnstile" | "hcaptcha" = "turnstile") => {
    const slot = document.createElement("div");
    document.body.append(slot);
    const onToken = vi.fn();
    const onError = vi.fn();
    const scriptUrl =
      provider === "turnstile" ? TURNSTILE : "https://js.hcaptcha.com/1/api.js?render=explicit";
    renderHostProvider(
      slot,
      { ...(request as ProviderRenderMessage), provider, scriptUrl },
      undefined,
      { onToken, onError },
    );
    return { onError };
  };
  const scripts = () => document.head.querySelectorAll<HTMLScriptElement>("script");

  it("aparta el modo compatible del widget mientras carga y lo restaura; carga una sola vez", async () => {
    const compat = createApi(() => BASE);
    const globals = window as unknown as Record<string, unknown>;
    globals.turnstile = compat;
    const real = { render: vi.fn(() => "p-1") };
    load();
    load();
    expect(scripts()).toHaveLength(1);
    expect("turnstile" in window).toBe(false);
    globals.turnstile = real;
    scripts()[0]?.onload?.(new Event("load"));
    expect(globals.turnstile).toBe(compat);
    await vi.waitFor(() => {
      expect(real.render).toHaveBeenCalledTimes(2);
    });
  });

  it("si el script falla: provider-load-failed, restaura y permite reintentar", async () => {
    const compat = createApi(() => BASE);
    const globals = window as unknown as Record<string, unknown>;
    globals.hcaptcha = compat;
    const first = load("hcaptcha");
    scripts()[0]?.onerror?.(new Event("error"));
    await vi.waitFor(() => {
      expect(first.onError).toHaveBeenCalledWith("provider-load-failed");
    });
    expect(globals.hcaptcha).toBe(compat);
    expect(scripts()).toHaveLength(0);
    load("hcaptcha");
    expect(scripts()).toHaveLength(1);
    scripts()[0]?.onerror?.(new Event("error"));
  });
});

describe("render implícito", () => {
  it("resuelve callbacks por nombre global al momento de llamarlos y pasa data-cdata", () => {
    const node = document.createElement("div");
    Object.assign(node.dataset, {
      sitekey: "sk",
      cdata: "pedido-42",
      callback: "onTok",
      errorCallback: "alert(1)",
      expiredCallback: "onExp",
    });
    const params = implicitParams(node, window);
    expect(params?.cData).toBe("pedido-42");
    expect(params?.["error-callback"]).toBeUndefined();
    const onTok = vi.fn();
    (window as unknown as Record<string, unknown>).onTok = onTok;
    (params?.callback as (t: string) => void)("tok");
    expect(onTok).toHaveBeenCalledWith("tok");
    expect(() => {
      callGlobal(window, "noExiste");
    }).not.toThrow();
    expect(implicitParams(document.createElement("div"), window)).toBeUndefined();
  });

  it("cData válido viaja en la URL del iframe; inválido no", () => {
    const make = (cData: string): URL => {
      const box = document.createElement("div");
      document.body.append(box);
      new CaptchaWidget(box, { sitekey: "s", baseUrl: BASE, cData });
      return new URL(box.querySelector("iframe")?.src ?? "");
    };
    expect(make("pedido-42").searchParams.get("cdata")).toBe("pedido-42");
    expect(make("con espacio").searchParams.has("cdata")).toBe(false);
  });
});

describe("src del script del proveedor", () => {
  it("se arma solo con la constante: la query del mensaje no viaja al <script>", async () => {
    const { isKnownScript, trustedScriptSrc } = await import("./host-provider");
    const hostile = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=evil&x=<y>";
    expect(isKnownScript("turnstile", hostile)).toBe(true);
    expect(trustedScriptSrc("turnstile")).toBe(
      "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
    );
    expect(isKnownScript("turnstile", "https://evil.example.com/turnstile/v0/api.js")).toBe(false);
  });
});
