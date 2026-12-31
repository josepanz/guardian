// Tema, tamaño e idioma del proveedor dibujado en la página host, y `setTheme`.
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CaptchaWidget } from "./controller";
import { defineGuardianCaptcha, type GuardianCaptchaElement } from "./element";
import { providerLook, trustedScriptSrc } from "./host-provider";
import { implicitParams } from "./implicit";
import { providerLanguageOf, type ProviderLanguage } from "./options";
import { parseParentMessage, parseProviderRender, type ProviderRenderMessage } from "./protocol";
import { GuardianCaptcha } from "./react";
import { hostFixture, resetDom } from "./test/host-fixtures";
import { createApi } from "./turnstile-compat";

const { BASE, request, fakeTurnstile, setup } = hostFixture;

afterEach(() => {
  resetDom();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const dark = (matches: boolean): Window =>
  ({ matchMedia: () => ({ matches }) }) as unknown as Window;

const look = (
  provider: ProviderRenderMessage["provider"],
  extra: Partial<ProviderRenderMessage>,
  prefersDark = false,
): Record<string, string> => providerLook({ ...request, provider, ...extra }, dark(prefersDark));

const slot = (): HTMLElement | null => document.querySelector<HTMLElement>(".gdn-provider");

const slotStyleWidth = (): string | undefined => slot()?.style.width;

/** Pide el proveedor desde el iframe y espera a que se dibuje. */
async function drawn(extra: Parameters<typeof setup>[0] = {}) {
  const h = setup(extra);
  const lib = fakeTurnstile();
  h.fromFrame(request);
  await vi.waitFor(() => {
    expect(lib.render).toHaveBeenCalledTimes(1);
  });
  const types = (): unknown[] => h.sent.map(([m]) => (m as { type: string }).type);
  return { ...h, lib, types };
}

const frameToken = { ns: "guardian-captcha", type: "token", token: "gct", expiresAt: 9e9 };

describe("mapeo por proveedor", () => {
  const all = { theme: "auto", size: "flexible", language: "pt" } as const;

  it("Turnstile recibe los tres valores tal cual", () => {
    expect(look("turnstile", all)).toEqual({ theme: "auto", size: "flexible", language: "pt" });
  });

  it("reCAPTCHA resuelve auto, cae en normal y no manda el idioma en render", () => {
    expect(look("recaptcha", all, true)).toEqual({ theme: "dark", size: "normal" });
    expect(look("recaptcha", all, false)).toEqual({ theme: "light", size: "normal" });
    expect(look("recaptcha", { theme: "dark", size: "compact" })).toEqual({
      theme: "dark",
      size: "compact",
    });
  });

  it("hCaptcha usa hl y los mismos recortes", () => {
    expect(look("hcaptcha", all, true)).toEqual({ theme: "dark", size: "normal", hl: "pt" });
  });

  it("sin opciones no se manda nada nuevo", () => {
    for (const p of ["turnstile", "hcaptcha", "recaptcha"] as const) {
      expect(look(p, {})).toEqual({});
    }
  });
});

describe("el src del script no admite texto ajeno", () => {
  const base = "https://www.google.com/recaptcha/api.js?render=explicit";

  it("solo reCAPTCHA lleva hl, y solo de la lista cerrada", () => {
    expect(trustedScriptSrc("recaptcha")).toBe(base);
    expect(trustedScriptSrc("recaptcha", "es")).toBe(`${base}&hl=es`);
    for (const bad of ["fr", "es&onload=x", '"><script>', "ES", ""]) {
      expect(trustedScriptSrc("recaptcha", bad as ProviderLanguage)).toBe(base);
    }
    expect(trustedScriptSrc("turnstile", "es")).not.toContain("hl=");
    expect(trustedScriptSrc("hcaptcha", "es")).not.toContain("hl=");
  });

  it("el locale del widget se reduce a es, en o pt", () => {
    expect(providerLanguageOf("es-PY")).toBe("es");
    expect(providerLanguageOf("PT_br")).toBe("pt");
    for (const bad of ["fr", "esperanto", "es&x=1", 3, undefined]) {
      expect(providerLanguageOf(bad)).toBeUndefined();
    }
  });

  it("carga reCAPTCHA con hl del widget, nunca con la query del mensaje", async () => {
    const h = setup({ locale: "pt-BR" });
    h.fromFrame({
      ...request,
      provider: "recaptcha",
      scriptUrl: "https://www.google.com/recaptcha/api.js?hl=fr&onload=malo",
    });
    await vi.waitFor(() => {
      expect(document.head.querySelector("script")?.src).toBe(`${base}&hl=pt`);
    });
  });
});

describe("validación de los valores nuevos", () => {
  it("un valor desconocido se ignora y el pedido sigue siendo válido", () => {
    expect(
      parseProviderRender({ ...request, theme: "rojo", size: "xl", language: "es&x" }),
    ).toEqual(request);
    const good = { ...request, theme: "dark", size: "compact", language: "en" };
    expect(parseProviderRender(good)).toEqual(good);
    const ns = "guardian-captcha";
    expect(parseParentMessage({ ns, type: "theme", theme: "dark" })).toEqual({
      ns,
      type: "theme",
      theme: "dark",
    });
    expect(parseParentMessage({ ns, type: "theme", theme: "rojo" })).toBeUndefined();
  });

  it("providerSize inválido no toca el render; setTheme inválido no redibuja", async () => {
    const h = await drawn({ providerSize: "enorme" as never, theme: "rosa" as never });
    expect(h.lib.options()).not.toHaveProperty("size");
    expect(h.lib.options()).not.toHaveProperty("theme");
    h.widget.setTheme("rosa" as never);
    expect(h.lib.render).toHaveBeenCalledTimes(1);
  });
});

describe("opciones del widget hacia el proveedor", () => {
  it("lo pasado al widget manda sobre el pedido", async () => {
    const h = await drawn({ theme: "dark", providerSize: "compact", locale: "en" });
    expect(h.lib.options()).toMatchObject({ theme: "dark", size: "compact", language: "en" });
  });

  it("flexible deja el contenedor al 100 % de ancho; sin opción no se toca", async () => {
    await drawn({ providerSize: "flexible" });
    expect(slotStyleWidth()).toBe("100%");
    resetDom();
    await drawn();
    expect(slotStyleWidth()).toBe("");
  });

  it("data-provider-size y render() aceptan providerSize; api.setTheme delega", () => {
    const node = document.createElement("div");
    node.dataset.sitekey = "k";
    node.dataset.providerSize = "flexible";
    expect(implicitParams(node, window)?.["provider-size"]).toBe("flexible");
    document.body.append(node);
    const spy = vi.spyOn(CaptchaWidget.prototype, "setTheme");
    const api = createApi(() => BASE);
    const id = api.render(node, { sitekey: "k", "provider-size": "flexible" });
    api.setTheme("dark", id);
    expect(spy).toHaveBeenCalledWith("dark");
  });
});

describe("setTheme", () => {
  it("antes del token: quita y redibuja con el mismo id; el anterior ya no avisa", async () => {
    const h = await drawn({ theme: "light" });
    h.fromFrame({ ns: "guardian-captcha", type: "ready" });
    const old = h.lib.options();
    h.widget.setTheme("dark");
    await vi.waitFor(() => {
      expect(h.lib.render).toHaveBeenCalledTimes(2);
    });
    expect(h.lib.remove).toHaveBeenCalledTimes(1);
    expect(h.lib.options().theme).toBe("dark");
    expect(document.querySelectorAll(".gdn-provider")).toHaveLength(1);
    old.callback("viejo");
    h.lib.options().callback("nuevo");
    expect(h.sent.filter(([m]) => (m as { token?: string }).token !== undefined)).toEqual([
      [{ type: "guardian-captcha:provider-token", id: "w-1", token: "nuevo" }, BASE],
    ]);
    expect(h.sent).toContainEqual([{ ns: "guardian-captcha", type: "theme", theme: "dark" }, BASE]);
  });

  it("el mismo tema no redibuja", async () => {
    const h = await drawn({ theme: "dark" });
    h.widget.setTheme("dark");
    expect(h.lib.render).toHaveBeenCalledTimes(1);
  });

  it("con el token ya dado y el proveedor a la vista: lo descarta y reinicia", async () => {
    const onExpired = vi.fn();
    const h = await drawn({ onExpired });
    h.lib.options().callback("p-tok");
    h.fromFrame(frameToken);
    expect(h.widget.getResponse()).toBe("gct");
    h.widget.setTheme("dark");
    expect(h.widget.getResponse()).toBeUndefined();
    expect(onExpired).toHaveBeenCalledTimes(1);
    expect(slot()).toBeNull();
    expect(h.sent.at(-1)?.[0]).toEqual({ ns: "guardian-captcha", type: "reset" });
    h.fromFrame({ ...request, id: "w-2" });
    await vi.waitFor(() => {
      expect(h.lib.render).toHaveBeenCalledTimes(2);
    });
    expect(h.lib.options().theme).toBe("dark");
  });

  it("con execution=execute, además vuelve a arrancar la verificación", async () => {
    const h = await drawn({ execution: "execute" });
    h.fromFrame({ ns: "guardian-captcha", type: "ready" });
    h.lib.options().callback("p-tok");
    h.fromFrame(frameToken);
    h.widget.setTheme("dark");
    expect(h.types().slice(-2)).toEqual(["reset", "execute"]);
  });

  it("con el proveedor ya retirado, conserva el token", async () => {
    const h = await drawn({ appearance: "interaction-only" });
    h.lib.options().callback("p-tok");
    h.fromFrame(frameToken);
    h.widget.setTheme("dark");
    expect(h.widget.getResponse()).toBe("gct");
    expect(h.lib.render).toHaveBeenCalledTimes(1);
  });

  it("antes de que el iframe esté listo, se le repite al avisar ready", () => {
    const h = setup();
    h.widget.setTheme("dark");
    expect(h.sent).toEqual([]);
    h.fromFrame({ ns: "guardian-captcha", type: "ready" });
    expect(h.sent).toEqual([[{ ns: "guardian-captcha", type: "theme", theme: "dark" }, BASE]]);
  });

  it("web component: setTheme no remonta y el atributo theme vuelve a mandar", () => {
    defineGuardianCaptcha();
    const node = document.createElement("guardian-captcha") as unknown as GuardianCaptchaElement;
    node.setAttribute("sitekey", "k");
    node.setAttribute("base-url", BASE);
    document.body.append(node);
    const frame = node.querySelector("iframe");
    node.setTheme("dark");
    expect(node.querySelector("iframe")).toBe(frame);
    node.setAttribute("locale", "es");
    expect(node.querySelector("iframe")?.src).toContain("theme=dark");
    node.setAttribute("theme", "light");
    expect(node.querySelector("iframe")?.src).toContain("theme=light");
  });

  it("React: cambiar theme usa setTheme sin remontar", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const spy = vi.spyOn(CaptchaWidget.prototype, "setTheme");
    const node = document.createElement("div");
    document.body.append(node);
    const root = createRoot(node);
    const show = (theme: "light" | "dark"): Promise<void> =>
      act(async () => {
        root.render(<GuardianCaptcha sitekey="k" baseUrl={BASE} theme={theme} />);
        await Promise.resolve();
      });
    await show("light");
    const frame = node.querySelector("iframe");
    await show("dark");
    expect(node.querySelector("iframe")).toBe(frame);
    expect(spy).toHaveBeenLastCalledWith("dark");
    act(() => {
      root.unmount();
    });
  });
});
