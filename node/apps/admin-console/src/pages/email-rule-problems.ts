// Etiquetas de los códigos de problema de las reglas de email (conjunto cerrado del servidor).
import type { MessageKey } from "../i18n";

const PROBLEMS = [
  "target",
  "operator",
  "effect",
  "pattern",
  "matchSubdomains",
  "priority",
  "validity",
  "description",
  "reason",
  "limit",
  "columns",
  "caseSensitive",
  "active",
  "validFrom",
  "validUntil",
] as const;

/** Etiqueta de un código de problema del servidor (conjunto cerrado; lo desconocido se muestra tal cual). */
export function problemLabel(t: (key: MessageKey) => string, code: string): string {
  const known = PROBLEMS.find((p) => p === code);
  return known === undefined ? code : t(`emailRules.problem.${known}`);
}
