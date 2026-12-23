// Atributos extensibles (oleada 22): lógica PURA del formulario generado desde el esquema del tenant.
// Patrón: funciones sin React — leer un `FormData` y producir el parche de atributos, y mostrar un
// valor guardado como texto de formulario. La validación fuerte es del servidor (422 con razones por
// campo); acá solo se arma el cuerpo con el tipo correcto y se evita mandar lo que no cambió.
import type { AttributeDefinition } from "../api/models";
import type { Json } from "../api/parse";
import type { Lang } from "../i18n";

/** Prefijo de los controles del formulario (`attr.<clave>`), para no chocar con otros campos. */
export const inputName = (key: string): string => `attr.${key}`;

/** Etiqueta del campo en el idioma activo (cae a español y, en último caso, a la clave). */
export function labelOf(def: AttributeDefinition, lang: Lang): string {
  const l = def.label[lang];
  if (l !== undefined && l !== "") return l;
  const es = def.label.es;
  return es !== undefined && es !== "" ? es : def.key;
}

/** Texto del formulario para un valor guardado (listas: una por línea). */
export function toFormText(type: string, value: unknown): string {
  if (value === undefined || value === null) return "";
  if (Array.isArray(value)) return value.map((v) => String(v)).join("\n");
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

/** Valor tipado desde el texto del control; `undefined` = vacío (sin valor), `invalid` = no sirve. */
export function fromFormText(
  type: string,
  raw: string,
): { readonly value: unknown } | { readonly invalid: true } | undefined {
  const text = type === "string_list" ? raw : raw.trim();
  if (text === "") return undefined;
  switch (type) {
    case "number":
    case "integer": {
      const n = Number(text);
      return Number.isFinite(n) ? { value: n } : { invalid: true };
    }
    case "boolean":
      return text === "true"
        ? { value: true }
        : text === "false"
          ? { value: false }
          : { invalid: true };
    case "string_list": {
      const items = text
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s !== "");
      return items.length === 0 ? undefined : { value: items };
    }
    default:
      return { value: text };
  }
}

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * Parche de atributos desde el formulario. Alta: solo los campos con valor. Edición (`current`): solo
 * lo que cambió; un campo vaciado que tenía valor va como `null` (lo borra). Un texto que no sirve
 * para el tipo (p. ej. letras en un entero) se manda tal cual: el servidor responde con la razón.
 */
export function readAttributes(
  defs: readonly AttributeDefinition[],
  data: FormData,
  current: Json | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const def of defs) {
    const raw = data.get(inputName(def.key));
    if (typeof raw !== "string") continue;
    const parsed = fromFormText(def.type, raw);
    const had = current !== undefined && Object.hasOwn(current, def.key);
    if (parsed === undefined) {
      if (had) out[def.key] = null;
    } else if ("invalid" in parsed) {
      out[def.key] = raw;
    } else if (!had || !same(current[def.key], parsed.value)) {
      out[def.key] = parsed.value;
    }
  }
  return out;
}

/** Valor guardado como texto corto para tablas y CSV (`pii` enmascarado, listas con `|`). */
export function displayValue(def: AttributeDefinition, value: unknown, maskPii: boolean): string {
  if (value === undefined || value === null) return "";
  if (maskPii && def.pii) return "***";
  return Array.isArray(value) ? value.map((v) => String(v)).join("|") : toFormText(def.type, value);
}

/** Descripción corta de los límites de un campo (para la ayuda bajo el control). */
export function limitsOf(def: AttributeDefinition): string {
  const parts: string[] = [];
  if (def.maxLength !== null) parts.push(`≤ ${String(def.maxLength)}`);
  if (def.min !== null) parts.push(`≥ ${String(def.min)}`);
  if (def.max !== null) parts.push(`≤ ${String(def.max)}`);
  return parts.join(" · ");
}
