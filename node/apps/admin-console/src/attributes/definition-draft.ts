// Borrador del formulario de una definición de atributo (oleada 22): estado controlado de la pantalla
// "Atributos", su conversión al cuerpo de la API y a una definición de muestra para la vista previa.
// Pura y sin React: se prueba aparte. El servidor es quien valida de verdad (422 con razones).
import {
  ATTRIBUTE_TYPES,
  type AttributeDefinition,
  type AttributeEntity,
  type AttributeType,
} from "../api/models";
import { fromFormText, toFormText } from "./attribute-form";

export interface Draft {
  readonly key: string;
  readonly labelEs: string;
  readonly labelEn: string;
  readonly labelPt: string;
  readonly type: AttributeType;
  readonly required: boolean;
  readonly defaultText: string;
  readonly maxLength: string;
  readonly min: string;
  readonly max: string;
  readonly pattern: string;
  readonly options: string;
  readonly editableBy: "admin" | "self";
  readonly pii: boolean;
  readonly claimName: string;
  readonly claimScope: string;
}

export const EMPTY_DRAFT: Draft = {
  key: "",
  labelEs: "",
  labelEn: "",
  labelPt: "",
  type: "string",
  required: false,
  defaultText: "",
  maxLength: "",
  min: "",
  max: "",
  pattern: "",
  options: "",
  editableBy: "admin",
  pii: false,
  claimName: "",
  claimScope: "",
};

export const isAttributeType = (v: string): v is AttributeType =>
  (ATTRIBUTE_TYPES as readonly string[]).includes(v);

/** Borrador desde una definición existente (para editarla). */
export function draftOf(def: AttributeDefinition): Draft {
  return {
    key: def.key,
    labelEs: def.label.es ?? "",
    labelEn: def.label.en ?? "",
    labelPt: def.label.pt ?? "",
    type: isAttributeType(def.type) ? def.type : "string",
    required: def.required,
    defaultText: toFormText(def.type, def.defaultValue),
    maxLength: def.maxLength === null ? "" : String(def.maxLength),
    min: def.min === null ? "" : String(def.min),
    max: def.max === null ? "" : String(def.max),
    pattern: def.pattern ?? "",
    options: def.options.join("\n"),
    editableBy: def.editableBy === "self" ? "self" : "admin",
    pii: def.pii,
    claimName: def.claim?.name ?? "",
    claimScope: def.claim?.scope ?? "",
  };
}

const lines = (text: string): string[] =>
  text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s !== "");

const numberOrNull = (text: string): number | null => {
  const t = text.trim();
  if (t === "") return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
};

/** ¿Hay lo mínimo para mostrar una muestra? (el resto lo valida el servidor). */
export const previewable = (d: Draft): boolean =>
  d.key.trim() !== "" &&
  d.labelEs.trim() !== "" &&
  d.labelEn.trim() !== "" &&
  d.labelPt.trim() !== "";

/** Definición de muestra: lo que renderiza el formulario generado. */
export function previewDef(d: Draft, entity: AttributeEntity): AttributeDefinition {
  const def = fromFormText(d.type, d.defaultText);
  return {
    id: "preview",
    entity,
    key: d.key.trim(),
    label: { es: d.labelEs, en: d.labelEn, pt: d.labelPt },
    type: d.type,
    required: d.required,
    defaultValue: def !== undefined && "value" in def ? def.value : null,
    maxLength: numberOrNull(d.maxLength),
    min: numberOrNull(d.min),
    max: numberOrNull(d.max),
    pattern: d.pattern.trim() === "" ? null : d.pattern.trim(),
    options: lines(d.options),
    editableBy: d.editableBy,
    pii: d.pii,
    claim:
      d.claimName.trim() === "" ? null : { name: d.claimName.trim(), scope: d.claimScope.trim() },
    position: 100,
    deletedAt: null,
  };
}

const TEXTUAL: readonly AttributeType[] = ["string", "string_list"];
const NUMERIC: readonly AttributeType[] = ["number", "integer"];

/**
 * Cuerpo de la API. Al crear lleva `entity`, `key` y `type`; al editar no (son inmutables) y lo vaciado
 * viaja como `null` para quitarlo. Solo se mandan los límites que aplican al tipo.
 */
export function bodyOf(
  d: Draft,
  entity: AttributeEntity,
  mode: "create" | "update",
): Record<string, unknown> {
  const p = previewDef(d, entity);
  const update = mode === "update";
  const orNull = <T>(v: T | null): T | null | undefined =>
    v === null ? (update ? null : undefined) : v;
  const body: Record<string, unknown> = {
    ...(update ? {} : { entity, key: p.key, type: d.type }),
    label: p.label,
    required: d.required,
    editableBy: entity === "user" ? d.editableBy : "admin",
    pii: d.pii,
  };
  const set = (name: string, value: unknown): void => {
    if (value !== undefined) body[name] = value;
  };
  set("defaultValue", orNull(p.defaultValue));
  set("maxLength", TEXTUAL.includes(d.type) ? orNull(p.maxLength) : update ? null : undefined);
  set("min", NUMERIC.includes(d.type) ? orNull(p.min) : update ? null : undefined);
  set("max", NUMERIC.includes(d.type) ? orNull(p.max) : update ? null : undefined);
  set("pattern", TEXTUAL.includes(d.type) ? orNull(p.pattern) : update ? null : undefined);
  if (d.type === "enum") body.options = p.options;
  else if (update) body.options = [];
  set("claim", orNull(p.claim));
  return body;
}
