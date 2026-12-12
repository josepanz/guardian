// Lectura de la cabecera `Cookie`. Patrón: parser mínimo sin dependencias — la escritura se hace
// con `serializeCookie` del core; acá solo se leen pares nombre=valor (sin decodificar).

export function parseCookies(header: string | undefined): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  if (header === undefined) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    const name = part.slice(0, eq).trim();
    // El primero gana: un duplicado posterior no pisa la cookie legítima.
    if (!Object.hasOwn(out, name)) out[name] = part.slice(eq + 1).trim();
  }
  return out;
}
