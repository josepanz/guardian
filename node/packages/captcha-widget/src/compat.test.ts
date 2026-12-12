import { afterEach, describe, expect, it } from "vitest";
import { defineGuardianCaptcha, GuardianCaptchaElement } from "./element";
import { createApi } from "./turnstile-compat";

const BASE = "https://captcha.example.com";

describe("API compatible con Turnstile", () => {
  let host: HTMLElement | undefined;
  afterEach(() => {
    host?.remove();
  });

  it("render, getResponse, isExpired, reset y remove", () => {
    host = document.createElement("div");
    document.body.append(host);
    const api = createApi(() => BASE);
    const id = api.render(host, { sitekey: "gck_x", action: "login", language: "es" });
    expect(id).toBeDefined();
    expect(host.querySelector("iframe")).not.toBeNull();
    expect(api.getResponse(id)).toBeUndefined();
    expect(api.isExpired(id)).toBe(false);
    api.reset(id);
    api.remove(id);
    expect(host.querySelector("iframe")).toBeNull();
  });

  it("no renderiza sin sitekey ni servidor", () => {
    host = document.createElement("div");
    expect(createApi(() => undefined).render(host, { sitekey: "k" })).toBeUndefined();
    expect(createApi(() => BASE).render(host, {})).toBeUndefined();
  });
});

describe("<guardian-captcha>", () => {
  it("se registra una vez y monta el iframe con el campo oculto del formulario", () => {
    defineGuardianCaptcha();
    defineGuardianCaptcha();
    const el = document.createElement("guardian-captcha");
    el.setAttribute("sitekey", "gck_x");
    el.setAttribute("base-url", BASE);
    document.body.append(el);
    expect(el).toBeInstanceOf(GuardianCaptchaElement);
    expect(el.querySelector("iframe")).not.toBeNull();
    expect(el.querySelector<HTMLInputElement>("input[type=hidden]")?.name).toBe(
      "guardian-captcha-response",
    );
    el.remove();
  });
});
