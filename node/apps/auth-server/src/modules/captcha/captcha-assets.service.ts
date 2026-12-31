// Activos servidos por el captcha: el script del widget (`api.js`) y la página del iframe aislado.
// Patrón: servicio de solo lectura con caché en memoria. El bundle IIFE lo produce
// `@josepanz/guardian-captcha-widget` (export `./iife`); se lee una vez, de forma asíncrona, al
// arrancar. Sin bundle, `api.js` responde 503 (fallo cerrado, no un script vacío). El HTML del frame
// se arma con escape estricto: ningún valor del request llega sin escapar al documento.
import { Injectable, Logger, type OnModuleInit } from "@nestjs/common";
import { readFile } from "node:fs/promises";
import type { SiteConfig, WidgetFooter } from "./captcha.types";
import { GATEWAY_FRONT_END } from "./gateway/gateway.types";
import { frameAncestors } from "./hosts";

const ESCAPES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
export const escapeHtml = (v: string): string => v.replace(/[&<>"']/g, (c) => ESCAPES[c] ?? c);

export interface FrameInput {
  readonly siteKey: string;
  /** Origen del que embebe (ya validado contra los hostnames del sitio). */
  readonly parentOrigin: string;
  readonly action: string;
  readonly locale: string;
  /** Tokens de tema ya validados por el DTO (`primary` sin `#`). */
  readonly theme?: { readonly theme?: string; readonly primary?: string; readonly radius?: string };
  /** Modo, ejecución y tamaño del widget (valores de un conjunto cerrado, ya validados). */
  readonly widget?: { readonly mode: string; readonly execution?: string; readonly size?: string };
  /** Idioma por defecto del sitio: el frame lo usa si no sabe mostrar `locale`. */
  readonly defaultLocale?: string;
  /** Tiempo mínimo visible del estado "verificando" (`widget.minVerifyingMs` del sitio). */
  readonly minVerifyingMs?: number;
  /** Pie del sitio (validado por `site-config`); viaja escapado en `data-*`, nunca como HTML. */
  readonly footer?: WidgetFooter | null;
  /** Dónde dibujar al proveedor externo (`frame` o `host`). */
  readonly providerRender?: string;
  /** `cdata` del integrador (ya validado por el DTO). */
  readonly cdata?: string;
}

/** CSP del iframe: `frame-ancestors` sale de los hostnames del sitio, nunca `*`. */
export function frameCsp(allowedHosts: readonly string[], config: SiteConfig): string {
  const gw = config.ladder.some((s) => s.kind === "gateway") ? config.gateway : undefined;
  const origins = gw === undefined ? [] : GATEWAY_FRONT_END[gw.provider].origins;
  const extra = origins.length > 0 ? ` ${origins.join(" ")}` : "";
  return [
    "default-src 'none'",
    `script-src 'self'${extra}`,
    "style-src 'self'",
    "img-src 'self' data:",
    `connect-src 'self'${extra}`,
    `frame-src ${origins.length > 0 ? origins.join(" ") : "'none'"}`,
    "worker-src blob:",
    "base-uri 'none'",
    "form-action 'none'",
    `frame-ancestors ${frameAncestors(allowedHosts)}`,
  ].join("; ");
}

function themeAttrs(i: FrameInput): string {
  const t = i.theme ?? {};
  return (
    (t.theme === undefined ? "" : ` data-theme="${escapeHtml(t.theme)}"`) +
    (t.primary === undefined ? "" : ` data-primary="${escapeHtml(t.primary)}"`) +
    (t.radius === undefined ? "" : ` data-radius="${escapeHtml(t.radius)}"`)
  );
}

function widgetAttrs(i: FrameInput): string {
  const w = i.widget;
  if (w === undefined) return "";
  return (
    ` data-mode="${escapeHtml(w.mode)}"` +
    (w.execution === undefined ? "" : ` data-execution="${escapeHtml(w.execution)}"`) +
    (w.size === undefined ? "" : ` data-size="${escapeHtml(w.size)}"`)
  );
}

function uiAttrs(i: FrameInput): string {
  const f = i.footer ?? undefined;
  return (
    (i.defaultLocale === undefined ? "" : ` data-default-locale="${escapeHtml(i.defaultLocale)}"`) +
    (i.minVerifyingMs === undefined
      ? ""
      : ` data-min-verifying-ms="${escapeHtml(String(i.minVerifyingMs))}"`) +
    (f === undefined ? "" : ` data-footer-text="${escapeHtml(f.text)}"`) +
    (f?.linkText === undefined || f.linkUrl === undefined
      ? ""
      : ` data-footer-link-text="${escapeHtml(f.linkText)}" data-footer-link-url="${escapeHtml(f.linkUrl)}"`)
  );
}

export function frameHtml(i: FrameInput): string {
  const a = (name: string, value: string): string => `data-${name}="${escapeHtml(value)}"`;
  return `<!doctype html>
<html lang="${escapeHtml(i.locale)}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>captcha</title></head>
<body><div id="gdn-root"></div>
<script src="/captcha/v1/api.js?frame=1" data-gdn-frame="1" ${a("sitekey", i.siteKey)} ${a("parent-origin", i.parentOrigin)} ${a("action", i.action)} ${a("locale", i.locale)}${themeAttrs(i)}${widgetAttrs(i)}${uiAttrs(i)}${i.providerRender === undefined ? "" : ` ${a("provider-render", i.providerRender)}`}${i.cdata === undefined ? "" : ` ${a("cdata", i.cdata)}`}></script>
</body>
</html>
`;
}

@Injectable()
export class CaptchaAssetsService implements OnModuleInit {
  private readonly logger = new Logger(CaptchaAssetsService.name);
  private bundle: Buffer | undefined;

  async onModuleInit(): Promise<void> {
    try {
      this.bundle = await readFile(require.resolve("@josepanz/guardian-captcha-widget/iife"));
    } catch {
      this.logger.warn("Bundle del widget no disponible: GET /captcha/v1/api.js responde 503");
    }
  }

  script(): Buffer | undefined {
    return this.bundle;
  }
}
