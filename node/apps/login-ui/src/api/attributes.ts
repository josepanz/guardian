// Atributos extensibles (oleada 22) en login-ui: campos `editableBy: self` que el tenant declaró, para
// "Mi cuenta" y el alta. Patrón: lectura defensiva — todo lo que llega del servidor se valida con type
// guards; los textos de la persona se muestran como TEXTO. El servidor vuelve a validar todo (422 con
// razones por campo `<clave>.<razón>`).
export const ATTRIBUTE_TYPES = [
  "string",
  "number",
  "integer",
  "boolean",
  "date",
  "enum",
  "string_list",
] as const;
export type AttributeType = (typeof ATTRIBUTE_TYPES)[number];

export interface SelfField {
  readonly key: string;
  readonly label: Readonly<Record<string, string>>;
  readonly type: AttributeType;
  readonly required: boolean;
  readonly options: readonly string[];
  readonly maxLength: number | null;
  readonly min: number | null;
  readonly max: number | null;
}

type Json = Readonly<Record<string, unknown>>;
const isRecord = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const isType = (v: unknown): v is AttributeType =>
  typeof v === "string" && (ATTRIBUTE_TYPES as readonly string[]).includes(v);
const numOrNull = (v: unknown): number | null => (typeof v === "number" ? v : null);

export function parseSelfFields(v: unknown): readonly SelfField[] {
  if (!Array.isArray(v)) return [];
  return (v as unknown[]).flatMap((f): SelfField[] => {
    if (!isRecord(f) || typeof f.key !== "string" || !isType(f.type)) return [];
    const label: Record<string, string> = {};
    if (isRecord(f.label)) {
      for (const [k, x] of Object.entries(f.label)) if (typeof x === "string") label[k] = x;
    }
    return [
      {
        key: f.key,
        label,
        type: f.type,
        required: f.required === true,
        options: Array.isArray(f.options)
          ? (f.options as unknown[]).filter((o): o is string => typeof o === "string")
          : [],
        maxLength: numOrNull(f.maxLength),
        min: numOrNull(f.min),
        max: numOrNull(f.max),
      },
    ];
  });
}

export function parseValues(v: unknown): Json {
  return isRecord(v) ? v : {};
}

export const inputName = (key: string): string => `attr.${key}`;

export function labelOf(f: SelfField, lang: string): string {
  const l = f.label[lang];
  if (l !== undefined && l !== "") return l;
  const es = f.label.es;
  return es !== undefined && es !== "" ? es : f.key;
}

export function toText(v: unknown): string {
  if (Array.isArray(v)) return v.map((x) => String(x)).join("\n");
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return "";
}

function fromText(type: AttributeType, raw: string): unknown {
  const text = type === "string_list" ? raw : raw.trim();
  if (text === "") return undefined;
  switch (type) {
    case "number":
    case "integer": {
      const n = Number(text);
      return Number.isFinite(n) ? n : text;
    }
    case "boolean":
      return text === "true" ? true : text === "false" ? false : text;
    case "string_list": {
      const items = text
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s !== "");
      return items.length === 0 ? undefined : items;
    }
    default:
      return text;
  }
}

/**
 * Parche desde el formulario. `current` (edición): solo lo que cambió y `null` para lo vaciado; sin
 * `current` (alta): solo los campos con valor. Un texto que no sirve para el tipo viaja tal cual.
 */
export function readValues(
  fields: readonly SelfField[],
  data: FormData,
  current: Json | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    const raw = data.get(inputName(f.key));
    if (typeof raw !== "string") continue;
    const value = fromText(f.type, raw);
    const had = current !== undefined && Object.hasOwn(current, f.key);
    if (value === undefined) {
      if (had) out[f.key] = null;
    } else if (!had || JSON.stringify(current[f.key]) !== JSON.stringify(value)) {
      out[f.key] = value;
    }
  }
  return out;
}

const REASON =
  /^([a-z][a-z0-9_]{0,39})\.(unknown|type|required|maxLength|min|max|pattern|option|items|readonly)$/;

/** Razón del servidor → `{ field, reason }` (ignora lo que no tiene la forma cerrada). */
export function splitReason(r: string): { field: string; reason: string } | undefined {
  const m = REASON.exec(r);
  return m?.[1] === undefined || m[2] === undefined ? undefined : { field: m[1], reason: m[2] };
}
