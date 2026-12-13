// Content-Security-Policy de login-ui. Patrón: política como dato — una sola definición (esta
// función) para el test que prohíbe `unsafe-inline`/`unsafe-eval` y para comprobar que la plantilla
// de nginx (`deploy/docker/nginx/security-headers.conf.template`) dice lo mismo. En producción la
// CSP la envía nginx como CABECERA (se arma al arrancar el contenedor con
// `GUARDIAN_CSP_FONT_ORIGINS`, `GUARDIAN_CSP_STYLE_ORIGINS` y `GUARDIAN_CSP_IMG_ORIGINS`, ver
// `deploy/docker/nginx/guardian-csp.envsh`); el build ya no la incrusta como `<meta>` porque una meta
// fija intersectaría con la cabecera y bloquearía los orígenes configurados.
// Sin scripts ni estilos en línea: los estilos dinámicos (branding) usan CSSOM (`style.setProperty`),
// que la CSP no bloquea. `frame-ancestors` solo existe como cabecera.

export interface CspOrigins {
  readonly font?: readonly string[];
  readonly style?: readonly string[];
  readonly img?: readonly string[];
}

export function buildCsp(origins: CspOrigins = {}): string {
  const directives: Record<string, string[]> = {
    "default-src": ["'none'"],
    "script-src": ["'self'"],
    "style-src": ["'self'", ...(origins.style ?? [])],
    // `data:` para el QR del alta de TOTP; el resto de imágenes solo de orígenes configurados.
    "img-src": ["'self'", "data:", ...(origins.img ?? [])],
    "font-src": ["'self'", ...(origins.font ?? [])],
    "connect-src": ["'self'"],
    // El widget de captcha vive en un iframe aislado del propio servidor (mismo origen).
    "frame-src": ["'self'"],
    "form-action": ["'self'"],
    "base-uri": ["'none'"],
    "object-src": ["'none'"],
  };
  return Object.entries(directives)
    .map(([name, values]) => `${name} ${values.join(" ")}`)
    .join("; ");
}

/** Tema montable: `custom.css` se carga después de `styles.css` (lo reemplaza un volumen o ConfigMap). */
export const CUSTOM_CSS_HREF = "/theme/custom.css";

/** Agrega el `<link>` de `custom.css` al final del `<head>` (después del CSS del bundle). */
export function injectCustomCss(html: string): string {
  return html.replace(
    "</head>",
    `  <link rel="stylesheet" href="${CUSTOM_CSS_HREF}" />\n  </head>`,
  );
}
