// Plantilla HTML del email (screenId `email`). Patrón: template method con escape único — el
// cuerpo, el encabezado y el pie se escapan UNA vez al armar el HTML; los colores, el radio y el
// logo salen de `screens.email` ya validado (hex, rango, https) y se vuelven a comprobar acá. En
// email el estilo en línea es lo correcto (los clientes de correo ignoran <style> y CSS externo),
// a diferencia de las UI web, que tienen CSP estricta. Los enlaces los arma el servidor.
import { escapeTenantText, type Palette, type ScreenTokens } from "../tenants/branding-schema";

const HEX = /^#[0-9a-f]{6}$/;
const HTTPS_URL = /^https:\/\/[^\s"'<>()\\]{1,500}$/;
const URL_IN_TEXT = /https:\/\/[^\s<>"']*[^\s<>"'.,;:!?]/g;

const DEFAULTS: Palette = {
  primary: "#1d4ed8",
  accent: "#0f766e",
  bg: "#f4f6fa",
  surface: "#ffffff",
  text: "#111827",
  muted: "#4b5563",
  danger: "#b91c1c",
};

export interface EmailHtmlInput {
  /** Asunto ya resuelto (solo se usa como <title>). */
  readonly subject: string;
  /** Cuerpo de la plantilla base, sin escapar (lo arma el servidor). */
  readonly body: string;
  readonly header?: string | undefined;
  readonly footer?: string | undefined;
  readonly tokens?: ScreenTokens | undefined;
}

function pick(palette: Palette | undefined, key: keyof Palette): string {
  const v = palette?.[key];
  return v !== undefined && HEX.test(v) ? v : DEFAULTS[key];
}

/** Escapa y convierte en enlaces las URL https del servidor (el tenant no pasa por acá). */
function linkify(text: string): string {
  return escapeTenantText(text).replace(
    URL_IN_TEXT,
    // El texto ya salió escapado (`&amp;` etc.): sirve igual como valor del href.
    (url) => `<a href="${url}" style="color:inherit">${url}</a>`,
  );
}

export function renderEmailHtml(input: EmailHtmlInput): string {
  const palette = input.tokens?.palette?.light;
  const bg = pick(palette, "bg");
  const surface = pick(palette, "surface");
  const text = pick(palette, "text");
  const muted = pick(palette, "muted");
  const primary = pick(palette, "primary");
  const r = input.tokens?.radius;
  const radius = r !== undefined && Number.isInteger(r) && r >= 0 && r <= 24 ? r : 8;
  const logo =
    input.tokens?.logoUrl !== undefined && HTTPS_URL.test(input.tokens.logoUrl)
      ? `<img src="${escapeTenantText(input.tokens.logoUrl)}" alt="" style="display:block;max-height:48px;margin:0 0 16px" />`
      : "";
  const header =
    input.header === undefined || input.header === ""
      ? ""
      : `<h1 style="margin:0 0 12px;font-size:20px;color:${primary}">${escapeTenantText(input.header)}</h1>`;
  const footer =
    input.footer === undefined || input.footer === ""
      ? ""
      : `<p style="margin:16px 0 0;font-size:12px;color:${muted}">${escapeTenantText(input.footer)}</p>`;
  const body = input.body
    .split(/\n{2,}/)
    .map((p) => `<p style="margin:0 0 12px;line-height:1.5">${linkify(p)}</p>`)
    .join("");
  return (
    `<!doctype html><html><head><meta charset="utf-8" /><title>${escapeTenantText(input.subject)}</title></head>` +
    `<body style="margin:0;padding:24px;background:${bg};font-family:system-ui,Arial,sans-serif;color:${text}">` +
    `<div style="max-width:520px;margin:0 auto;padding:24px;background:${surface};border-radius:${String(radius)}px">` +
    `${logo}${header}${body}${footer}</div></body></html>`
  );
}
