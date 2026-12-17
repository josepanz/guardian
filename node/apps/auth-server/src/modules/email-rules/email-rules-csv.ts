// CSV de reglas de email (oleada 15a): importación y exportación. Patrón: funciones puras.
// Exportación con protección contra inyección de fórmulas (CSV injection, OWASP): una celda que
// empieza con `=`, `+`, `-`, `@`, tab o CR se prefija con `'` para que una planilla no la ejecute; al
// importar, ese prefijo se quita (ida y vuelta sin pérdida). Importación: RFC 4180 (comillas dobles,
// comas y saltos de línea dentro de celdas entrecomilladas, CRLF o LF), BOM tolerado, tope de tamaño
// y de filas; los errores son por línea con códigos cerrados (nunca el contenido recibido).
// La columna `reason` (oleada 16a) va al final y es opcional al importar (un CSV anterior sin ella
// sigue siendo válido).
export const CSV_COLUMNS = [
  "target",
  "operator",
  "pattern",
  "effect",
  "priority",
  "caseSensitive",
  "matchSubdomains",
  "validFrom",
  "validUntil",
  "active",
  "description",
  "reason",
] as const;
export type CsvColumn = (typeof CSV_COLUMNS)[number];

export const MAX_CSV_BYTES = 1_048_576;
export const MAX_CSV_ROWS = 5000;

const FORMULA_START = /^[=+\-@\t\r]/;
const ESCAPED_FORMULA = /^'[=+\-@\t\r]/;

/** Protege una celda contra la inyección de fórmulas y la entrecomilla si hace falta. */
export function csvCell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return /[",\r\n\t]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

export function toCsv(
  rows: readonly (readonly (string | number | boolean | null | undefined)[])[],
): string {
  return rows.map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** Quita el prefijo `'` que agregó la exportación (solo si lo que sigue es un inicio de fórmula). */
export const unescapeCell = (text: string): string =>
  ESCAPED_FORMULA.test(text) ? text.slice(1) : text;

export type CsvParse =
  | { readonly ok: true; readonly rows: readonly (readonly string[])[] }
  | { readonly ok: false; readonly problem: "too_large" | "too_many_rows" | "unterminated_quote" };

/** Parsea CSV a filas de celdas (sin interpretar). */
export function parseCsv(text: string): CsvParse {
  if (Buffer.byteLength(text, "utf8") > MAX_CSV_BYTES) return { ok: false, problem: "too_large" };
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  let touched = false;
  const endRow = (): boolean => {
    if (touched || row.length > 0 || cell.length > 0) {
      row.push(cell);
      // fila totalmente vacía (línea en blanco): se ignora
      if (!(row.length === 1 && row[0] === "")) rows.push(row);
    }
    row = [];
    cell = "";
    touched = false;
    return rows.length <= MAX_CSV_ROWS + 1; // + encabezado
  };
  for (let i = 0; i < src.length; i += 1) {
    const ch = src.charAt(i);
    if (quoted) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else quoted = false;
      } else cell += ch;
      continue;
    }
    if (ch === '"' && cell.length === 0) {
      quoted = true;
      touched = true;
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
      touched = true;
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && src[i + 1] === "\n") i += 1;
      if (!endRow()) return { ok: false, problem: "too_many_rows" };
    } else cell += ch;
  }
  if (quoted) return { ok: false, problem: "unterminated_quote" };
  if (!endRow()) return { ok: false, problem: "too_many_rows" };
  return { ok: true, rows };
}

export interface CsvRuleRow {
  /** Número de línea de datos (el encabezado es la 1). */
  readonly line: number;
  readonly cells: Readonly<Partial<Record<CsvColumn, string>>>;
  /** La fila tiene más celdas que el encabezado. */
  readonly tooWide: boolean;
}

export type CsvTable =
  | { readonly ok: true; readonly rows: readonly CsvRuleRow[] }
  | { readonly ok: false; readonly problem: string };

/** Encabezado obligatorio (columnas conocidas en cualquier orden; target/operator/pattern/effect obligatorias). */
export function readRuleTable(text: string): CsvTable {
  const parsed = parseCsv(text);
  if (!parsed.ok) return { ok: false, problem: parsed.problem };
  const [header, ...data] = parsed.rows;
  if (header === undefined) return { ok: false, problem: "empty" };
  const index = new Map<CsvColumn, number>();
  for (const [i, name] of header.entries()) {
    const col = CSV_COLUMNS.find((c) => c.toLowerCase() === name.trim().toLowerCase());
    if (col === undefined || index.has(col)) return { ok: false, problem: "bad_header" };
    index.set(col, i);
  }
  for (const required of ["target", "operator", "pattern", "effect"] as const) {
    if (!index.has(required)) return { ok: false, problem: "bad_header" };
  }
  if (data.length > MAX_CSV_ROWS) return { ok: false, problem: "too_many_rows" };
  const rows = data.map((cells, n): CsvRuleRow => {
    const out: Partial<Record<CsvColumn, string>> = {};
    for (const [col, i] of index) {
      const v = cells[i];
      if (v !== undefined) out[col] = unescapeCell(v);
    }
    return { line: n + 2, cells: out, tooWide: cells.length > header.length };
  });
  return { ok: true, rows };
}
