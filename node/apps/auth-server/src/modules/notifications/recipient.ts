// Utilidades de destinatario: enmascarado para logs y ledger, y normalización E.164 del teléfono.
// Patrón: funciones puras. El prefijo por defecto viene de la config (nunca fijo en el código).

/** `ana@example.com` -> `a***@example.com`; otro valor se enmascara salvo sus 2 últimos caracteres. */
export function maskRecipient(to: string): string {
  const at = to.indexOf("@");
  if (at > 0) return `${to.slice(0, 1)}***${to.slice(at)}`;
  return `${"*".repeat(Math.max(to.length - 2, 1))}${to.slice(-2)}`;
}

const E164 = /^\+[1-9][0-9]{6,14}$/;

/**
 * Normaliza un teléfono a E.164. Acepta `+`, `00` o número nacional (se le antepone `defaultPrefix`,
 * quitando ceros iniciales). `undefined` si no se puede llegar a un E.164 válido.
 */
export function normalizePhone(raw: string, defaultPrefix: string | undefined): string | undefined {
  const digits = raw.trim().replace(/[\s().-]/g, "");
  let candidate: string;
  if (digits.startsWith("+")) candidate = digits;
  else if (digits.startsWith("00")) candidate = `+${digits.slice(2)}`;
  else if (defaultPrefix !== undefined) candidate = `${defaultPrefix}${digits.replace(/^0+/, "")}`;
  else return undefined;
  return E164.test(candidate) ? candidate : undefined;
}
