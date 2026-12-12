// Navegación de salida. Patrón: allowlist — la UI nunca decide a dónde ir: solo sigue la URL que
// devuelve el servidor, y aun así la valida. `resume` es una ruta del propio origen (el servidor
// emite el código y redirige: la UI jamás lo ve); `redirect` (denegación) va al `redirect_uri`
// registrado del cliente, solo http(s).
import type { NextStep } from "./api/client";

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
      return url.protocol === "https:" || url.protocol === "http:" ? url.toString() : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}
