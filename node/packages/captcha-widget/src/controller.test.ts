import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CaptchaWidget } from "./controller";

const BASE = "https://captcha.example.com";
const msg = (data: unknown, origin: string, source: unknown): MessageEvent =>
  new MessageEvent("message", { data, origin, source: source as MessageEventSource });
const token = (t: string, expiresAt: number): unknown => ({
  ns: "guardian-captcha",
  type: "token",
  token: t,
  expiresAt,
});

describe("CaptchaWidget", () => {
  let host: HTMLElement;
  beforeEach(() => {
    host = document.createElement("div");
    document.body.append(host);
  });
  afterEach(() => {
    host.remove();
    vi.useRealTimers();
  });

  it("arma el iframe con el origen real de la página, no el del hash", () => {
    window.location.hash = "#origin=https://evil.example.org";
    const w = new CaptchaWidget(host, { sitekey: "gck_x", baseUrl: BASE, action: "login" });
    const src = new URL(host.querySelector("iframe")?.src ?? "");
    expect(src.origin).toBe(BASE);
    expect(src.searchParams.get("origin")).toBe(window.location.origin);
    expect(src.searchParams.get("sitekey")).toBe("gck_x");
    expect(src.toString()).not.toContain("evil");
    w.remove();
  });

  it("manda solo el idioma base del locale (es-PY -> es) y omite uno inválido", () => {
    const srcOf = (locale: string): URL => {
      const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE, locale });
      const src = new URL(host.querySelector("iframe")?.src ?? "");
      w.remove();
      return src;
    };
    expect(srcOf("es-PY").searchParams.get("locale")).toBe("es");
    expect(srcOf("pt_BR").searchParams.get("locale")).toBe("pt");
    expect(srcOf("EN").searchParams.get("locale")).toBe("en");
    expect(srcOf("no válido").searchParams.has("locale")).toBe(false);
  });

  it("el sandbox del iframe deja abrir el enlace del pie en una pestaña nueva", () => {
    const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE });
    const sandbox = host.querySelector("iframe")?.getAttribute("sandbox") ?? "";
    expect(sandbox.split(" ")).toEqual(
      expect.arrayContaining(["allow-scripts", "allow-popups", "allow-popups-to-escape-sandbox"]),
    );
    expect(sandbox).not.toContain("allow-top-navigation");
    w.remove();
  });

  it("ignora mensajes de un origen inválido y acepta los del servidor", () => {
    const cb = vi.fn();
    const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE, callback: cb });
    const frameWin = host.querySelector("iframe")?.contentWindow;
    const future = Date.now() / 1000 + 300;
    window.dispatchEvent(msg(token("evil", future), "https://evil.example.org", frameWin));
    window.dispatchEvent(msg(token("otra-ventana", future), BASE, window));
    expect(cb).not.toHaveBeenCalled();
    expect(w.getResponse()).toBeUndefined();
    window.dispatchEvent(msg(token("ok", future), BASE, frameWin));
    expect(cb).toHaveBeenCalledWith("ok");
    expect(w.getResponse()).toBe("ok");
    w.remove();
  });

  it("renueva el token antes de que venza", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE, refreshBeforeSeconds: 30 });
    const frameWin = host.querySelector("iframe")?.contentWindow;
    if (frameWin === null || frameWin === undefined) throw new Error("sin contentWindow");
    const post = vi.spyOn(frameWin, "postMessage");
    const exp = Date.now() / 1000 + 100;
    window.dispatchEvent(msg(token("t1", exp), BASE, frameWin));
    vi.advanceTimersByTime(69_000);
    expect(post).not.toHaveBeenCalled();
    vi.advanceTimersByTime(2_000);
    expect(post).toHaveBeenCalledWith({ ns: "guardian-captcha", type: "refresh" }, BASE);
    w.remove();
  });

  it("reset y remove limpian el estado y el DOM", () => {
    const w = new CaptchaWidget(host, { sitekey: "k", baseUrl: BASE });
    const frameWin = host.querySelector("iframe")?.contentWindow;
    window.dispatchEvent(msg(token("t", Date.now() / 1000 + 300), BASE, frameWin));
    expect(w.getResponse()).toBe("t");
    w.reset();
    expect(w.getResponse()).toBeUndefined();
    w.remove();
    expect(host.querySelector("iframe")).toBeNull();
  });

  it("rechaza una baseUrl inválida", () => {
    expect(() => new CaptchaWidget(host, { sitekey: "k", baseUrl: "nada" })).toThrow();
  });
});

describe("tokens de tema del widget", () => {
  it("van al iframe solo si son válidos", () => {
    const host = document.createElement("div");
    document.body.append(host);
    const ok = new CaptchaWidget(host, {
      sitekey: "k",
      baseUrl: BASE,
      theme: "dark",
      primary: "#112233",
      radius: 8,
    });
    const src = new URL(host.querySelector("iframe")?.src ?? "");
    expect(src.searchParams.get("theme")).toBe("dark");
    expect(src.searchParams.get("primary")).toBe("112233");
    expect(src.searchParams.get("radius")).toBe("8");
    ok.remove();
    const bad = new CaptchaWidget(host, {
      sitekey: "k",
      baseUrl: BASE,
      primary: "red;x",
      radius: 99,
    });
    const badSrc = new URL(host.querySelector("iframe")?.src ?? "");
    expect(badSrc.searchParams.has("primary")).toBe(false);
    expect(badSrc.searchParams.has("radius")).toBe(false);
    bad.remove();
    host.remove();
  });

  it("el web component toma los atributos y descarta los inválidos", async () => {
    const { defineGuardianCaptcha, ELEMENT_NAME } = await import("./element");
    defineGuardianCaptcha();
    const el = document.createElement(ELEMENT_NAME);
    el.setAttribute("sitekey", "k");
    el.setAttribute("base-url", BASE);
    el.setAttribute("primary", "#abcdef");
    el.setAttribute("radius", "zz");
    el.setAttribute("theme", "light");
    document.body.append(el);
    const src = new URL(el.querySelector("iframe")?.src ?? "");
    expect(src.searchParams.get("primary")).toBe("abcdef");
    expect(src.searchParams.get("theme")).toBe("light");
    expect(src.searchParams.has("radius")).toBe(false);
    el.remove();
  });
});
