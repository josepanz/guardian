// Content-Security-Policy estricta de login-ui. Patrón: política como dato — una sola fuente
// (esta función) para la meta del build y para el test que prohíbe `unsafe-inline`/`unsafe-eval`.
// Sin scripts ni estilos en línea: todo es `'self'`. Los estilos dinámicos (branding por tenant)
// se aplican con la API CSSOM (`style.setProperty`), que la CSP no bloquea.
// `frame-ancestors` no se puede fijar por meta: lo envía el servidor que hospeda la UI como cabecera.

export function buildCsp(): string {
  const directives: Record<string, string[]> = {
    "default-src": ["'none'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "img-src": ["'self'", "https:", "data:"],
    "font-src": ["'self'"],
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

/** Inserta la CSP como `<meta>` justo después de `<head>`; no toca nada más. */
export function injectCspMeta(html: string): string {
  const meta = `<meta http-equiv="Content-Security-Policy" content="${buildCsp()}" />`;
  return html.replace("<head>", `<head>\n    ${meta}`);
}
