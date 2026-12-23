// Lector de CSV (RFC 4180) para importar personas. Patrón: función pura sin dependencias — comillas
// dobles con `""`, comas y saltos de línea dentro de comillas, CRLF o LF, BOM inicial. Es el inverso de
// `csvCell` (exportación): una celda que empieza con `'` seguido de `= + - @` o tab/CR vuelve a su valor
// original (la exportación antepone `'` para neutralizar fórmulas).
const CELL_FORMULA = /^'[=+\-@\t\r]/;

/** Filas del CSV; una fila vacía (solo un salto) se omite. Devuelve `undefined` si las comillas no cierran. */
export function parseCsv(text: string): string[][] | undefined {
  const src = text.startsWith("﻿") ? text.slice(1) : text;
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  let touched = false;
  for (let i = 0; i < src.length; i += 1) {
    const c = src[i] ?? "";
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else quoted = false;
      } else cell += c;
      continue;
    }
    if (c === '"' && cell === "") {
      quoted = true;
      touched = true;
    } else if (c === ",") {
      row.push(cell);
      cell = "";
      touched = true;
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i += 1;
      if (touched || cell !== "" || row.length > 0) {
        row.push(cell);
        rows.push(row);
      }
      row = [];
      cell = "";
      touched = false;
    } else {
      cell += c;
      touched = true;
    }
  }
  if (quoted) return undefined;
  if (touched || cell !== "" || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

/** Deshace la neutralización de fórmulas de la exportación. */
export const unescapeCell = (cell: string): string =>
  CELL_FORMULA.test(cell) ? cell.slice(1) : cell;
