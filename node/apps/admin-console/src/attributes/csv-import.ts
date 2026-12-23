// Importación de personas desde CSV (oleada 22). Patrón: función pura — convierte el CSV en las filas del
// endpoint `POST /users/import` (el mismo cuerpo que el JSON): columnas `username`, `email`, `name`,
// `phone`, `passwordHash`, `emailVerified`, `roles` (separados por `|`) y `attr.<clave>` por atributo
// declarado. Un atributo no declarado, un encabezado repetido o una fila de largo distinto se rechazan:
// la consola no adivina. El servidor valida cada fila de nuevo (tipos, topes, claves, roles).
import type { AttributeDefinition } from "../api/models";
import { fromFormText } from "./attribute-form";
import { parseCsv, unescapeCell } from "./csv-parse";

const FIXED = [
  "username",
  "email",
  "name",
  "phone",
  "passwordHash",
  "emailVerified",
  "roles",
] as const;
const ATTR_PREFIX = "attr.";

export type CsvImportError =
  "empty" | "format" | "header.duplicate" | "header.unknown" | "header.username" | "row.length";

export type CsvImportResult =
  | { readonly rows: readonly Record<string, unknown>[] }
  | { readonly error: CsvImportError; readonly line?: number };

export function csvToUserRows(text: string, defs: readonly AttributeDefinition[]): CsvImportResult {
  const table = parseCsv(text);
  if (table === undefined) return { error: "format" };
  const [header, ...body] = table;
  if (header === undefined || body.length === 0) return { error: "empty" };
  const names = header.map((h) => h.trim());
  if (new Set(names).size !== names.length) return { error: "header.duplicate" };
  const byKey = new Map(defs.map((d) => [d.key, d]));
  for (const name of names) {
    const known =
      (FIXED as readonly string[]).includes(name) ||
      (name.startsWith(ATTR_PREFIX) && byKey.has(name.slice(ATTR_PREFIX.length)));
    if (!known) return { error: "header.unknown" };
  }
  if (!names.includes("username") && !names.includes("email")) return { error: "header.username" };
  const rows: Record<string, unknown>[] = [];
  for (const [i, cells] of body.entries()) {
    if (cells.length !== names.length) return { error: "row.length", line: i + 2 };
    const row: Record<string, unknown> = {};
    const attributes: Record<string, unknown> = {};
    for (const [c, name] of names.entries()) {
      const raw = unescapeCell(cells[c] ?? "");
      if (raw === "") continue;
      if (name.startsWith(ATTR_PREFIX)) {
        const def = byKey.get(name.slice(ATTR_PREFIX.length));
        if (def === undefined) continue;
        const parsed = fromFormText(
          def.type,
          def.type === "string_list" ? raw.replaceAll("|", "\n") : raw,
        );
        attributes[def.key] =
          parsed === undefined ? undefined : "value" in parsed ? parsed.value : raw;
      } else if (name === "roles") {
        row.roles = raw
          .split("|")
          .map((r) => r.trim())
          .filter((r) => r !== "");
      } else if (name === "emailVerified") {
        row.emailVerified = raw.trim().toLowerCase() === "true";
      } else {
        row[name] = raw;
      }
    }
    if (typeof row.username !== "string")
      row.username = typeof row.email === "string" ? row.email : "";
    if (Object.keys(attributes).length > 0) row.attributes = attributes;
    rows.push(row);
  }
  return { rows };
}
