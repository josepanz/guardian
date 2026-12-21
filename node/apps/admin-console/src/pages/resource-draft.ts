// Líneas del catálogo de permisos que escribe la persona: `clave` o `clave | es | en | pt` (las
// descripciones son opcionales y van en ese orden). Patrón: parseo puro — la validación real (clave
// cerrada, descripción acotada) es del servidor; acá solo se arma el cuerpo sin adivinar.
export interface PermissionDraft {
  readonly key: string;
  readonly description?: Readonly<Record<"es" | "en" | "pt", string>> | Record<string, string>;
}

const LANGS = ["es", "en", "pt"] as const;

export function parsePermissionLines(raw: string): PermissionDraft[] {
  const seen = new Set<string>();
  const out: PermissionDraft[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const [key = "", ...texts] = line.split("|").map((p) => p.trim());
    if (key === "" || seen.has(key)) continue;
    seen.add(key);
    const description: Record<string, string> = {};
    LANGS.forEach((lang, i) => {
      const text = texts[i];
      if (text !== undefined && text !== "") description[lang] = text;
    });
    out.push(Object.keys(description).length === 0 ? { key } : { key, description });
  }
  return out;
}
