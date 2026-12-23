// Atributos extensibles (oleada 22): reglas PURAS de definición y de validación de valores. Patrón:
// evaluador sin base de datos y con razones cerradas (nombres de campo, nunca valores del usuario).
// Reglas de seguridad (cada una con su test):
//  - la fila solo guarda lo declarado en la definición del tenant: una clave no declarada es 422;
//  - solo valores PLANOS (texto, número, booleano, fecha ISO, opción) o listas de textos: nunca objetos
//    anidados ni listas de otra cosa;
//  - topes: 50 campos por entidad y tenant, 4 KiB compactos por fila, 1000 caracteres por texto y 50
//    ítems por lista; sin caracteres de control ni sustitutos sueltos (PostgreSQL rechaza `\u0000`);
//  - claves prohibidas (`__proto__`, `constructor`, `prototype`…) y fusiones SIN herencia de prototipo
//    (`Object.create(null)`): un atributo no puede contaminar `Object.prototype`;
//  - `pattern` corre con RE2 (tiempo lineal) y falla cerrado si no compila;
//  - los claims de atributos salen SOLO dentro del claim `ext` (namespace propio), solo si el nombre
//    está en la allowlist de claims y el scope pedido lo cubre: nunca pisan sub/iss/aud/roles/…
import { CLAIM_NAME, isReservedClaim } from "../../common/reserved-claims";
import { isValidRegex, regexMatches } from "../jit/rule-matcher";

export const ATTRIBUTE_ENTITIES = [
  "user",
  "tenant",
  "membership",
  "client",
  "role",
  "resource",
] as const;
export type AttributeEntity = (typeof ATTRIBUTE_ENTITIES)[number];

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

export const EDITABLE_BY = ["admin", "self"] as const;
export type EditableBy = (typeof EDITABLE_BY)[number];

export const LOCALES = ["es", "en", "pt"] as const;

/** Claim de salida: el atributo viaja como `ext.<name>` si el scope pedido incluye `scope`. */
export interface AttributeClaim {
  readonly name: string;
  readonly scope: string;
}

export interface AttributeDef {
  readonly key: string;
  readonly label: Readonly<Record<"es" | "en" | "pt", string>>;
  readonly type: AttributeType;
  readonly required: boolean;
  readonly defaultValue: AttributeValue | null;
  readonly maxLength: number | null;
  readonly min: number | null;
  readonly max: number | null;
  readonly pattern: string | null;
  readonly options: readonly string[];
  readonly editableBy: EditableBy;
  readonly pii: boolean;
  readonly claim: AttributeClaim | null;
}

export type AttributeValue = string | number | boolean | readonly string[];
export type AttributeMap = Readonly<Record<string, AttributeValue>>;

// ------------------------------------------------------------------ topes

export const KEY_PATTERN = /^[a-z][a-z0-9_]{0,39}$/;
export const MAX_FIELDS_PER_ENTITY = 50;
export const MAX_ROW_BYTES = 4096;
export const MAX_STRING = 1000;
export const MAX_LIST_ITEMS = 50;
export const MAX_OPTIONS = 50;
export const MAX_OPTION_LENGTH = 100;
export const MAX_LABEL = 80;
export const NAMESPACE_CLAIM = "ext";
export const MAX_CLAIMS = 20;
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]{1,64}$/;

/**
 * Claves que ninguna definición puede usar: las que contaminan o confunden objetos (`__proto__`,
 * `constructor`, `prototype`) y los nombres estructurales del modelo.
 */
export const RESERVED_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "proto",
  "id",
  "public_id",
  "tenant",
  "tenant_id",
  "attributes",
  "ext",
  "sub",
  "iss",
  "aud",
  "roles",
  "permissions",
  "scope",
  "amr",
  "acr",
]);

export const isReservedKey = (key: string): boolean => RESERVED_KEYS.has(key.toLowerCase());

// Control C0 salvo tabulación y salto de línea; DEL.

const CONTROL = /[\u0000-\u0008\u000B-\u001F\u007F]/;
const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Sin sustitutos UTF-16 sueltos (PostgreSQL los rechaza en jsonb). */
const isWellFormed = (v: string): boolean =>
  !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(v);

/** Texto bien formado, sin control y dentro del tope. */
export function isCleanText(v: unknown, max: number): v is string {
  return typeof v === "string" && v.length <= max && isWellFormed(v) && !CONTROL.test(v);
}

export function isValidDate(v: string): boolean {
  const m = DATE_ONLY.exec(v);
  if (m === null) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d;
}

// ------------------------------------------------------------------ definiciones

/** Entrada de una definición (alta/edición), ya con tipos, sin validar los límites. */
export interface DefinitionInput {
  readonly entity: unknown;
  readonly key: unknown;
  readonly label: unknown;
  readonly type: unknown;
  readonly required?: unknown;
  readonly defaultValue?: unknown;
  readonly maxLength?: unknown;
  readonly min?: unknown;
  readonly max?: unknown;
  readonly pattern?: unknown;
  readonly options?: unknown;
  readonly editableBy?: unknown;
  readonly pii?: unknown;
  readonly claim?: unknown;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Razones por las que una definición no es válida (vacío = válida). Son nombres de campo
 * (`key.reserved`, `claim.name.notAllowed`…), nunca valores. `allowedClaims` es la allowlist de claims
 * del servidor (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`).
 */
export function definitionProblems(
  d: DefinitionInput,
  allowedClaims: readonly string[],
): readonly string[] {
  const out: string[] = [];
  if (
    typeof d.entity !== "string" ||
    !(ATTRIBUTE_ENTITIES as readonly string[]).includes(d.entity)
  ) {
    out.push("entity");
  }
  if (typeof d.key !== "string" || !KEY_PATTERN.test(d.key)) out.push("key");
  else if (isReservedKey(d.key)) out.push("key.reserved");
  if (!isRecord(d.label)) out.push("label");
  else {
    for (const l of LOCALES) {
      const v = d.label[l];
      if (typeof v !== "string" || v.trim() === "" || !isCleanText(v, MAX_LABEL)) {
        out.push(`label.${l}`);
      }
    }
  }
  const type = d.type;
  if (typeof type !== "string" || !(ATTRIBUTE_TYPES as readonly string[]).includes(type)) {
    out.push("type");
    return out;
  }
  const t = type as AttributeType;
  if (d.required !== undefined && typeof d.required !== "boolean") out.push("required");
  if (d.pii !== undefined && typeof d.pii !== "boolean") out.push("pii");
  const editableBy = d.editableBy ?? "admin";
  if (typeof editableBy !== "string" || !(EDITABLE_BY as readonly string[]).includes(editableBy)) {
    out.push("editableBy");
  } else if (editableBy === "self" && d.entity !== "user") out.push("editableBy.selfOnlyUser");
  const textual = t === "string" || t === "string_list";
  const numeric = t === "number" || t === "integer";
  if (d.maxLength !== undefined && d.maxLength !== null) {
    if (!textual) out.push("maxLength.notApplicable");
    else if (
      !Number.isInteger(d.maxLength) ||
      (d.maxLength as number) < 1 ||
      (d.maxLength as number) > MAX_STRING
    ) {
      out.push("maxLength");
    }
  }
  for (const bound of ["min", "max"] as const) {
    const v = d[bound];
    if (v === undefined || v === null) continue;
    if (!numeric) out.push(`${bound}.notApplicable`);
    else if (typeof v !== "number" || !Number.isFinite(v)) out.push(bound);
  }
  if (
    typeof d.min === "number" &&
    typeof d.max === "number" &&
    Number.isFinite(d.min) &&
    Number.isFinite(d.max) &&
    d.min > d.max
  ) {
    out.push("min.greaterThanMax");
  }
  if (d.pattern !== undefined && d.pattern !== null) {
    if (!textual) out.push("pattern.notApplicable");
    else if (typeof d.pattern !== "string" || !isValidRegex(d.pattern)) out.push("pattern");
  }
  const options = d.options ?? [];
  if (t === "enum") {
    if (
      !Array.isArray(options) ||
      options.length === 0 ||
      options.length > MAX_OPTIONS ||
      !options.every((o) => isCleanText(o, MAX_OPTION_LENGTH) && o.trim() !== "") ||
      new Set(options as string[]).size !== options.length
    ) {
      out.push("options");
    }
  } else if (!Array.isArray(options) || options.length > 0) out.push("options.notApplicable");
  if (d.claim !== undefined && d.claim !== null) {
    if (!isRecord(d.claim)) out.push("claim");
    else {
      const { name, scope } = d.claim;
      if (typeof name !== "string" || !CLAIM_NAME.test(name) || isReservedClaim(name)) {
        out.push("claim.name");
      } else if (!allowedClaims.includes(name)) out.push("claim.name.notAllowed");
      if (typeof scope !== "string" || !SCOPE_TOKEN.test(scope)) out.push("claim.scope");
    }
  }
  // El valor por defecto cumple las mismas reglas que cualquier valor.
  if (d.defaultValue !== undefined && d.defaultValue !== null && out.length === 0) {
    const probe = toDef(d);
    if (valueProblem(probe, d.defaultValue) !== null) out.push("defaultValue");
  }
  return [...new Set(out)];
}

/** Definición normalizada desde una entrada ya validada (sin heredar nada del objeto original). */
export function toDef(d: DefinitionInput): AttributeDef {
  const label = d.label as Record<string, string>;
  const claim = d.claim as { name: string; scope: string } | null | undefined;
  return {
    key: d.key as string,
    label: { es: label.es ?? "", en: label.en ?? "", pt: label.pt ?? "" },
    type: d.type as AttributeType,
    required: d.required === true,
    defaultValue: (d.defaultValue ?? null) as AttributeValue | null,
    maxLength: (d.maxLength ?? null) as number | null,
    min: (d.min ?? null) as number | null,
    max: (d.max ?? null) as number | null,
    pattern: (d.pattern ?? null) as string | null,
    options: ((d.options ?? []) as string[]).slice(),
    editableBy: (d.editableBy ?? "admin") as EditableBy,
    pii: d.pii === true,
    claim: claim === null || claim === undefined ? null : { name: claim.name, scope: claim.scope },
  };
}

// ------------------------------------------------------------------ valores

/** Razón cerrada de por qué `value` no sirve para `def` (`null` = sirve). */
export function valueProblem(def: AttributeDef, value: unknown): string | null {
  switch (def.type) {
    case "string":
      return textProblem(def, value);
    case "string_list": {
      if (!Array.isArray(value)) return "type";
      if (value.length > MAX_LIST_ITEMS) return "items";
      for (const item of value as unknown[]) {
        const p = textProblem(def, item);
        if (p !== null) return p === "type" ? "type" : p;
      }
      return null;
    }
    case "number":
    case "integer": {
      if (typeof value !== "number" || !Number.isFinite(value)) return "type";
      if (def.type === "integer" && !Number.isSafeInteger(value)) return "type";
      if (def.min !== null && value < def.min) return "min";
      if (def.max !== null && value > def.max) return "max";
      return null;
    }
    case "boolean":
      return typeof value === "boolean" ? null : "type";
    case "date":
      return typeof value === "string" && isValidDate(value) ? null : "type";
    case "enum":
      return typeof value === "string" && def.options.includes(value) ? null : "option";
  }
}

function textProblem(def: AttributeDef, value: unknown): string | null {
  if (typeof value !== "string") return "type";
  if (!isWellFormed(value) || CONTROL.test(value)) return "type";
  if (value.length > (def.maxLength ?? MAX_STRING)) return "maxLength";
  if (def.pattern !== null && regexMatches(def.pattern, value) !== true) return "pattern";
  return null;
}

export type Actor = "admin" | "self" | "system";

export interface ApplyOptions {
  readonly actor: Actor;
  /** `create` aplica defaults y exige los `required`; `update` solo vigila lo que se toca. */
  readonly mode: "create" | "update";
}

export interface ApplyResult {
  readonly ok: boolean;
  readonly value: AttributeMap;
  /** `<clave>.<razón>` por campo, o `attributes.<razón>` global. Nunca valores. */
  readonly problems: readonly string[];
}

const SAFE_KEY_ECHO = /^[a-z][a-z0-9_]{0,39}$/;

/**
 * Aplica un parche de atributos sobre los actuales contra las definiciones VIVAS del tenant.
 * - `patch` debe ser un objeto plano; `null` en un campo lo borra (si no es `required`);
 * - una clave no declarada o prohibida es `<clave>.unknown`; si la clave no es presentable, el error
 *   no la repite (`attributes.key`);
 * - `actor: "self"` solo puede tocar campos `editableBy: self`;
 * - el resultado se arma sin herencia de prototipo y se mide: más de 4 KiB compactos es `attributes.tooLarge`.
 */
export function applyAttributes(
  defs: readonly AttributeDef[],
  current: unknown,
  patch: unknown,
  opts: ApplyOptions,
): ApplyResult {
  const problems: string[] = [];
  const byKey = new Map<string, AttributeDef>(defs.map((d) => [d.key, d]));
  const merged = new Map<string, AttributeValue>();
  // Lo guardado: solo lo declarado y que siga siendo válido; lo huérfano se conserva fuera de la vista.
  const stored = isRecord(current) ? current : {};
  for (const key of Object.keys(stored)) {
    const def = byKey.get(key);
    if (def !== undefined && valueProblem(def, stored[key]) === null) {
      merged.set(key, stored[key] as AttributeValue);
    }
  }
  if (!isRecord(patch)) {
    return { ok: false, value: toRecord(merged), problems: ["attributes.type"] };
  }
  const keys = Object.keys(patch);
  if (keys.length > MAX_FIELDS_PER_ENTITY) {
    return { ok: false, value: toRecord(merged), problems: ["attributes.tooMany"] };
  }
  for (const key of keys) {
    const echo = SAFE_KEY_ECHO.test(key) ? key : null;
    const def = isReservedKey(key) ? undefined : byKey.get(key);
    if (def === undefined) {
      problems.push(echo === null ? "attributes.key" : `${echo}.unknown`);
      continue;
    }
    if (opts.actor === "self" && def.editableBy !== "self") {
      problems.push(`${key}.readonly`);
      continue;
    }
    const value = patch[key];
    if (value === null) {
      if (def.required) problems.push(`${key}.required`);
      else merged.delete(key);
      continue;
    }
    const p = valueProblem(def, value);
    if (p !== null) problems.push(`${key}.${p}`);
    else merged.set(key, normalize(value as AttributeValue));
  }
  if (opts.mode === "create") {
    for (const def of defs) {
      if (merged.has(def.key) || problems.some((p) => p.startsWith(`${def.key}.`))) continue;
      if (def.defaultValue !== null && valueProblem(def, def.defaultValue) === null) {
        merged.set(def.key, normalize(def.defaultValue));
      } else if (def.required && (opts.actor !== "self" || def.editableBy === "self")) {
        problems.push(`${def.key}.required`);
      }
    }
  }
  const value = toRecord(merged);
  if (Buffer.byteLength(JSON.stringify(value), "utf8") > MAX_ROW_BYTES) {
    problems.push("attributes.tooLarge");
  }
  return { ok: problems.length === 0, value, problems: [...new Set(problems)] };
}

const normalize = (v: AttributeValue): AttributeValue =>
  Array.isArray(v) ? [...(v as string[])] : v;

/** Mapa sin prototipo → objeto plano ordenado por clave (estable para el checksum y el diff). */
function toRecord(m: ReadonlyMap<string, AttributeValue>): AttributeMap {
  const out: Record<string, AttributeValue> = {};
  for (const key of [...m.keys()].sort()) {
    Object.defineProperty(out, key, {
      value: m.get(key),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

/** Lo guardado visto por la API: solo claves declaradas y válidas (lo huérfano no se expone). */
export function visibleAttributes(defs: readonly AttributeDef[], stored: unknown): AttributeMap {
  const out = new Map<string, AttributeValue>();
  if (!isRecord(stored)) return {};
  for (const def of defs) {
    if (!Object.prototype.hasOwnProperty.call(stored, def.key)) continue;
    const v = stored[def.key];
    if (valueProblem(def, v) === null) out.set(def.key, normalize(v as AttributeValue));
  }
  return toRecord(out);
}

/** Lo que ve alguien que NO puede leer datos personales: los campos `pii` salen enmascarados. */
export const MASK = "***";
export function maskPii(defs: readonly AttributeDef[], attrs: AttributeMap): AttributeMap {
  const pii = new Set(defs.filter((d) => d.pii).map((d) => d.key));
  const out: Record<string, AttributeValue> = {};
  for (const [k, v] of Object.entries(attrs)) out[k] = pii.has(k) ? MASK : v;
  return out;
}

/** Solo los campos `editableBy: self` (lo que muestra /v1/me). */
export function selfAttributes(defs: readonly AttributeDef[], attrs: AttributeMap): AttributeMap {
  const self = new Set(defs.filter((d) => d.editableBy === "self").map((d) => d.key));
  const out: Record<string, AttributeValue> = {};
  for (const [k, v] of Object.entries(attrs)) if (self.has(k)) out[k] = v;
  return out;
}

// ------------------------------------------------------------------ claims

/**
 * Claims de atributos para un token: SOLO bajo el namespace `ext`, solo definiciones con `claim` cuyo
 * nombre siga en la allowlist y cuyo scope esté entre los pedidos. Devuelve `{}` si no hay nada.
 */
export function attributeClaims(
  defs: readonly AttributeDef[],
  stored: unknown,
  scopes: ReadonlySet<string>,
  allowedClaims: readonly string[],
): Readonly<Record<string, Readonly<Record<string, AttributeValue>>>> {
  const ext: Record<string, AttributeValue> = {};
  if (!isRecord(stored)) return {};
  let count = 0;
  for (const def of defs) {
    if (def.claim === null || count >= MAX_CLAIMS) continue;
    const { name, scope } = def.claim;
    if (!scopes.has(scope)) continue;
    if (!CLAIM_NAME.test(name) || isReservedClaim(name) || !allowedClaims.includes(name)) continue;
    if (!Object.prototype.hasOwnProperty.call(stored, def.key)) continue;
    const v = stored[def.key];
    if (valueProblem(def, v) !== null) continue;
    Object.defineProperty(ext, name, {
      value: normalize(v as AttributeValue),
      enumerable: true,
      writable: true,
      configurable: true,
    });
    count += 1;
  }
  return count === 0 ? {} : { [NAMESPACE_CLAIM]: ext };
}

// ------------------------------------------------------------------ filtros

/** Filtro por un atributo DECLARADO: la clave nunca viaja de la persona a SQL (Prisma la parametriza). */
export type AttributeFilter =
  | { readonly path: readonly [string]; readonly equals: string | number | boolean }
  | { readonly path: readonly [string]; readonly array_contains: readonly string[] };

/**
 * Filtro `clave = valor` sobre `attributes`, solo si la clave está declarada y el valor sirve para su
 * tipo (en las listas, "contiene"). Devuelve la razón cerrada (`<clave>.unknown|type|...`) si no.
 * El valor llega como texto (query string) y se convierte al tipo declarado.
 */
export function attributeFilter(
  defs: readonly AttributeDef[],
  key: string,
  raw: string,
): { readonly filter: AttributeFilter } | { readonly problem: string } {
  const def = isReservedKey(key) ? undefined : defs.find((d) => d.key === key);
  if (def === undefined)
    return { problem: KEY_PATTERN.test(key) ? `${key}.unknown` : "attributes.key" };
  const value = attributeFromCsv(def, raw);
  if (value === null) return { problem: `${key}.type` };
  const probe = def.type === "string_list" ? (value as string[]) : value;
  if (valueProblem(def, probe) !== null) return { problem: `${key}.type` };
  if (def.type === "string_list") {
    return { filter: { path: [key], array_contains: probe as string[] } };
  }
  return { filter: { path: [key], equals: value as string | number | boolean } };
}

// ------------------------------------------------------------------ CSV

const FORMULA_START = /^[=+\-@\t\r]/;

/** Celda CSV (RFC 4180) con la fórmula neutralizada (OWASP "CSV injection"). */
export function csvCell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return /[",\r\n\t]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** Valor de un atributo como texto de CSV (las listas se unen con `|`). */
export function attributeToCsv(v: AttributeValue | undefined): string {
  if (v === undefined) return "";
  return Array.isArray(v) ? (v as string[]).join("|") : String(v);
}

/**
 * Inverso de `attributeToCsv` para un tipo dado. Un texto que no calza con el tipo se devuelve tal cual:
 * `applyAttributes` lo rechaza con la razón `type`. Vacío = "sin valor" (`null`).
 */
export function attributeFromCsv(def: AttributeDef, text: string): unknown {
  if (text === "") return null;
  switch (def.type) {
    case "number":
    case "integer":
      return text.trim() !== "" && Number.isFinite(Number(text)) ? Number(text) : text;
    case "boolean":
      return text === "true" ? true : text === "false" ? false : text;
    case "string_list":
      return text.split("|");
    default:
      return text;
  }
}
