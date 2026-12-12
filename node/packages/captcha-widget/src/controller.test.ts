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
