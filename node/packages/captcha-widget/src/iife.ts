// Punto de entrada del script servido (`GET /captcha/v1/api.js`). Dos modos según el <script>:
//  - dentro del iframe (`data-gdn-frame`): arranca la aplicación aislada con la config que el servidor
//    escribió en los data-* (ya validada); el origen del padre NO sale del hash.
//  - en la página del sitio: expone `window.guardianCaptcha` (y `window.turnstile` con
//    `?compat=turnstile`), registra `<guardian-captcha>`, renderiza `.guardian-captcha` /
//    `.cf-turnstile` salvo `?render=explicit` y llama a `?onload=<función>`.
import { defineGuardianCaptcha, setDefaultBaseUrl } from "./element";
import { FrameApp } from "./frame-app";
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
    const { sitekey, parentOrigin, action, locale } = data;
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
        theme: themeFromData(data),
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
  const api = createApi(() => base);
  window.guardianCaptcha = api;
  const compat = src.searchParams.get("compat") === "turnstile";
  if (compat) window.turnstile = api;
  if (src.searchParams.get("render") !== "explicit") {
    const selector = compat ? ".guardian-captcha, .cf-turnstile" : ".guardian-captcha";
    for (const node of document.querySelectorAll<HTMLElement>(selector)) {
      const sitekey = node.dataset.sitekey;
      if (sitekey !== undefined) api.render(node, { sitekey, action: node.dataset.action });
    }
  }
  const onload = src.searchParams.get("onload");
  if (onload !== null && /^[A-Za-z_$][\w$]*$/.test(onload)) {
    const cb = (window as unknown as Record<string, unknown>)[onload];
    if (typeof cb === "function") (cb as () => void)();
  }
}

const current = document.currentScript;
if (current instanceof HTMLScriptElement) boot(current);
