// Textos de las razones de la política de contraseñas que devuelve el servidor (conjunto cerrado).
// Una razón desconocida cae en el mensaje genérico: nunca se muestra texto del servidor.
import type { MessageKey } from "../i18n";

const REASONS: ReadonlyMap<string, MessageKey> = new Map<string, MessageKey>([
  ["too_short", "password.reason.too_short"],
  ["too_long", "password.reason.too_long"],
  ["breached", "password.reason.breached"],
  ["trivial", "password.reason.trivial"],
  ["contains_identifier", "password.reason.contains_identifier"],
]);

export function reasonKeys(reasons: readonly string[]): MessageKey[] {
  const keys = reasons.flatMap((r) => {
    const key = REASONS.get(r);
    return key === undefined ? [] : [key];
  });
  return keys.length > 0 ? keys : ["password.reason.generic"];
}
