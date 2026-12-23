// Atributos extensibles de la persona (oleada 22) para la UI. `GET /v1/me` (el `sessionPath` del BFF)
// devuelve `attributes: { fields, values }` con lo que el tenant declaró `editableBy: self` y su valor.
// Patrón: lectura defensiva y tipada — nada de lo que llega se asume; los valores se muestran como texto.
// Solo guía la UI: el servidor valida de nuevo al guardar (`PATCH /v1/me/attributes`).
import type { SessionInfo } from "./provider.js";

export type AttributeType =
  "string" | "number" | "integer" | "boolean" | "date" | "enum" | "string_list";

export type AttributeValue = string | number | boolean | readonly string[];

export interface SelfAttributeField {
  readonly key: string;
  /** Etiqueta por idioma (`es`, `en`, `pt`). */
  readonly label: Readonly<Record<string, string>>;
  readonly type: AttributeType;
  readonly required: boolean;
  readonly options: readonly string[];
}

export interface SessionAttributes {
  readonly fields: readonly SelfAttributeField[];
  /** Sin prototipo: un atributo llamado `constructor` o `__proto__` no pisa nada. */
  readonly values: Readonly<Record<string, AttributeValue>>;
}

const TYPES: readonly string[] = [
  "string",
  "number",
  "integer",
  "boolean",
  "date",
  "enum",
  "string_list",
];
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const isType = (v: unknown): v is AttributeType => typeof v === "string" && TYPES.includes(v);

function plain(v: unknown): AttributeValue | undefined {
  if (typeof v === "string" || typeof v === "boolean") return v;
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (Array.isArray(v) && v.every((x) => typeof x === "string")) return [...v];
  return undefined;
}

/** Campos y valores `editableBy: self` de la sesión; vacío si el tenant no declaró ninguno. */
export function sessionAttributes(session: SessionInfo): SessionAttributes {
  const values = Object.create(null) as Record<string, AttributeValue>;
  const raw = session.attributes;
  if (!isRecord(raw)) return { fields: [], values };
  const fields: SelfAttributeField[] = [];
  if (Array.isArray(raw.fields)) {
    for (const f of raw.fields as unknown[]) {
      if (!isRecord(f) || typeof f.key !== "string" || !isType(f.type)) continue;
      const label: Record<string, string> = {};
      if (isRecord(f.label)) {
        for (const [k, x] of Object.entries(f.label)) if (typeof x === "string") label[k] = x;
      }
      fields.push({
        key: f.key,
        label,
        type: f.type,
        required: f.required === true,
        options: Array.isArray(f.options)
          ? (f.options as unknown[]).filter((o): o is string => typeof o === "string")
          : [],
      });
    }
  }
  if (isRecord(raw.values)) {
    for (const [k, x] of Object.entries(raw.values)) {
      const v = plain(x);
      if (v !== undefined) values[k] = v;
    }
  }
  return { fields, values };
}

/** Etiqueta del campo en `lang` (cae a español y a la clave). */
export function attributeLabel(field: SelfAttributeField, lang: string): string {
  const l = field.label[lang];
  if (l !== undefined && l !== "") return l;
  const es = field.label.es;
  return es !== undefined && es !== "" ? es : field.key;
}
