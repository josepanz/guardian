// Lectura de formularios no controlados. Patrón: helpers puros sobre `FormData` — texto recortado y
// listas de una entrada por línea (sin vacías ni repetidas), para armar los cuerpos de la API sin
// castear. La validación real es del servidor; acá solo se normaliza la entrada.
export function text(data: FormData, name: string): string {
  const raw = data.get(name);
  return typeof raw === "string" ? raw.trim() : "";
}

/** Una entrada por línea; descarta vacías y repetidas conservando el orden. */
export function lines(data: FormData, name: string): string[] {
  return [
    ...new Set(
      text(data, name)
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l !== ""),
    ),
  ];
}

/** Valores separados por espacios (p. ej. scopes). */
export function words(data: FormData, name: string): string[] {
  return [
    ...new Set(
      text(data, name)
        .split(/\s+/)
        .filter((w) => w !== ""),
    ),
  ];
}

/** Valores tildados de un grupo de casillas con el mismo `name`. */
export function checked(data: FormData, name: string): string[] {
  return data.getAll(name).filter((v): v is string => typeof v === "string");
}
