// Punto de entrada del script servido (`GET /captcha/v1/api.js`). Dos modos según el <script>:
//  - dentro del iframe (`data-gdn-frame`): arranca la aplicación aislada con la config que el servidor
//    escribió en los data-* (ya validada); el origen del padre NO sale del hash.
//  - en la página del sitio: expone `window.guardianCaptcha` (y `window.turnstile` con
//    `?compat=turnstile`), registra `<guardian-captcha>`, renderiza `.guardian-captcha` /
//    `.cf-turnstile` salvo `?render=explicit` y llama a `?onload=<función>`.
import { defineGuardianCaptcha, setDefaultBaseUrl } from "./element";
import { FrameApp } from "./frame-app";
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
    const { sitekey, parentOrigin, action, locale } = data;
    const ui = parseUiOptions({ mode: data.mode, execution: data.execution, size: data.size });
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
      const sitekey = node.dataset.sitekey;
      if (sitekey === undefined) continue;
      // Atributos `data-*` del contenedor: mismas opciones que `render` (data-mode, data-appearance...).
      const d = node.dataset;
      api.render(node, {
        sitekey,
        action: d.action,
        cData: d.cdata,
        mode: d.mode,
        appearance: d.appearance,
        execution: d.execution,
        retry: d.retry,
        "retry-interval": d.retryInterval,
        "refresh-expired": d.refreshExpired,
        size: d.size,
        theme: d.theme,
        "response-field-name": d.responseFieldName,
      });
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
