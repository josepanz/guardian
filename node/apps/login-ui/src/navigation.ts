// Navegación de salida. Patrón: allowlist — la UI nunca decide a dónde ir: solo sigue la URL que
// devuelve el servidor, y aun así la valida. `resume` es una ruta del propio origen (el servidor
// emite el código y redirige: la UI jamás lo ve); `redirect` (denegación) va al `redirect_uri`
// registrado del cliente: http(s) o, para apps nativas (RFC 8252 §7.1), un esquema propio en notación de
// dominio inverso (`com.example.app:/cb`); nunca `javascript:`, `data:`, `file:` ni esquemas sin punto.
import type { NextStep } from "./api/client";

const DENIED_SCHEMES = new Set([
  "javascript",
  "vbscript",
  "data",
  "file",
  "filesystem",
  "about",
  "blob",
  "ws",
  "wss",
  "ftp",
  "mailto",
  "tel",
  "sms",
  "intent",
  "chrome",
  "view-source",
  "jar",
  "content",
]);
const REVERSE_DOMAIN_SCHEME = /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+:$/;

/** Esquema propio de una app nativa: dominio inverso (con punto) y fuera de la lista de peligrosos. */
function isNativeScheme(protocol: string): boolean {
  return (
    REVERSE_DOMAIN_SCHEME.test(protocol) &&
    !DENIED_SCHEMES.has(protocol.slice(0, -1).split(".")[0] ?? "")
  );
}

export function targetFor(step: NextStep): string | undefined {
  if (step.next === "resume") {
    try {
      const url = new URL(step.resumeUrl, window.location.origin);
      return url.pathname === "/oauth2/authorize/resume"
        ? `${url.pathname}${url.search}`
        : undefined;
    } catch {
      return undefined;
    }
  }
  if (step.next === "redirect") {
    try {
      const url = new URL(step.redirectUrl);
      return url.protocol === "https:" || url.protocol === "http:" || isNativeScheme(url.protocol)
        ? url.toString()
        : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}
