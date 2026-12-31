// Punto de entrada del script servido (`GET /captcha/v1/api.js`). Dos modos según el <script>:
//  - dentro del iframe (`data-gdn-frame`): arranca la aplicación aislada con la config que el servidor
//    escribió en los data-* (ya validada); el origen del padre NO sale del hash.
//  - en la página del sitio: expone `window.guardianCaptcha` (y `window.turnstile` con
//    `?compat=turnstile`), registra `<guardian-captcha>`, renderiza `.guardian-captcha` /
//    `.cf-turnstile` salvo `?render=explicit` y llama a `?onload=<función>`.
import { defineGuardianCaptcha, setDefaultBaseUrl } from "./element";
import { FrameApp, parseFooter, parseMinVerifyingMs } from "./frame-app";
import { callGlobal, implicitParams } from "./implicit";
import { parseUiOptions } from "./options";
import { originOf } from "./protocol";
import { themeFromData } from "./theme";
import { createApi, type CaptchaApiSurface } from "./turnstile-compat";

declare global {
  interface Window {
    guardianCaptcha?: CaptchaApiSurface;
    turnstile?: CaptchaApiSurface;
  }
}

function boot(script: HTMLScriptElement): void {
  const data = script.dataset;
  if (data.gdnFrame !== undefined) {
    const { sitekey, parentOrigin, action, locale, cdata } = data;
    const ui = parseUiOptions({ mode: data.mode, execution: data.execution, size: data.size });
    const footer = parseFooter({
      text: data.footerText,
      linkText: data.footerLinkText,
      linkUrl: data.footerLinkUrl,
    });
    const root = document.getElementById("gdn-root");
    const parent = window.parent;
    if (sitekey === undefined || parentOrigin === undefined || root === null || parent === window)
      return;
    new FrameApp(
      root,
      {
        sitekey,
        parentOrigin,
        action: action ?? "default",
        locale: locale ?? "es",
        ...(cdata === undefined ? {} : { cdata }),
        ...(data.defaultLocale === undefined ? {} : { fallbackLocale: data.defaultLocale }),
        minVerifyingMs: parseMinVerifyingMs(data.minVerifyingMs),
        ...(footer === undefined ? {} : { footer }),
        theme: themeFromData(data),
        ...(ui.mode === undefined ? {} : { mode: ui.mode }),
        ...(ui.execution === undefined ? {} : { execution: ui.execution }),
        ...(ui.size === undefined ? {} : { size: ui.size }),
      },
      parent,
      window.location.origin,
    ).start();
    return;
  }
  const src = new URL(script.src);
  const base = originOf(src.origin);
  setDefaultBaseUrl(base);
  defineGuardianCaptcha();
  const compat = src.searchParams.get("compat") === "turnstile";
  const api = createApi(() => base, compat ? "cf-turnstile-response" : "guardian-captcha-response");
  window.guardianCaptcha = api;
  if (compat) window.turnstile = api;
  if (src.searchParams.get("render") !== "explicit") {
    const selector = compat ? ".guardian-captcha, .cf-turnstile" : ".guardian-captcha";
    for (const node of document.querySelectorAll<HTMLElement>(selector)) {
      const params = implicitParams(node, window);
      if (params !== undefined) api.render(node, params);
    }
  }
  const onload = src.searchParams.get("onload");
  if (onload !== null) callGlobal(window, onload);
}

const current = document.currentScript;
if (current instanceof HTMLScriptElement) boot(current);
