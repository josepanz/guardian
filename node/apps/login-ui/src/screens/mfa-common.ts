// Utilidades compartidas de las pantallas de segundo factor: mensaje de error por estado HTTP y
// destino tras cerrar el factor. La UI nunca decide a dónde ir: sigue el `next` del servidor.
import { ApiError, type MfaDone } from "../api/client";
import type { MessageKey } from "../i18n";
import { targetFor } from "../navigation";

/** Clave de mensaje para un error del servidor (el cuerpo nunca se muestra). */
export function mfaErrorKey(e: unknown): MessageKey {
  const status = e instanceof ApiError ? e.status : 0;
  if (status === 401) return "mfa.error.invalid";
  if (status === 404) return "mfa.error.expired";
  if (status === 429) return "mfa.error.rateLimited";
  if (status === 503) return "mfa.error.delivery";
  return "mfa.error.generic";
}

/** Sigue el siguiente paso del servidor: consentimiento dentro de la UI o navegación del navegador. */
export function followNext(
  done: MfaDone,
  to: {
    readonly interactionId: string;
    readonly navigate: (path: string) => void;
    readonly go: (url: string) => void;
  },
): void {
  if (done.next === "consent") {
    to.navigate(`/consent?interaction_id=${encodeURIComponent(to.interactionId)}`);
    return;
  }
  if (done.next === "terms") {
    to.navigate(`/terms?interaction_id=${encodeURIComponent(to.interactionId)}`);
    return;
  }
  if (done.next === "notice") {
    to.navigate(`/notice?interaction_id=${encodeURIComponent(to.interactionId)}`);
    return;
  }
  if (done.next === "mfa") {
    to.navigate(`/mfa?interaction_id=${encodeURIComponent(to.interactionId)}`);
    return;
  }
  const target = targetFor(done);
  if (target === undefined) throw new ApiError(502);
  to.go(target);
}
