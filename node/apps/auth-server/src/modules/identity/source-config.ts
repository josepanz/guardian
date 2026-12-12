// Lectura tipada de `IdentitySource.config` (JSON de la base). Patrón: parser defensivo —
// el JSON se valida al guardar (API de administración) y se vuelve a estrechar al leer; un valor
// ausente o de tipo equivocado es `undefined`, nunca una conversión implícita.
export type ConfigObject = Readonly<Record<string, unknown>>;

export function asConfig(json: unknown): ConfigObject {
  return typeof json === "object" && json !== null && !Array.isArray(json)
    ? (json as ConfigObject)
    : {};
}

export const cfgString = (c: ConfigObject, key: string): string | undefined => {
  const v = c[key];
  return typeof v === "string" && v !== "" ? v : undefined;
};

export const cfgNumber = (c: ConfigObject, key: string): number | undefined => {
  const v = c[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
};

export const cfgBool = (c: ConfigObject, key: string): boolean | undefined => {
  const v = c[key];
  return typeof v === "boolean" ? v : undefined;
};

export const cfgObject = (c: ConfigObject, key: string): ConfigObject => asConfig(c[key]);

export const cfgStrings = (c: ConfigObject, key: string): string[] => {
  const v = c[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
};
