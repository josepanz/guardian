// Exportación a CSV (RFC 4180) sin dependencias. Reglas de seguridad:
//  - inyección de fórmulas: una celda que empieza con `= + - @` (o tab / retorno) se prefija con `'`
//    para que Excel o Calc la traten como texto, no como fórmula (OWASP "CSV injection"); es el mismo
//    criterio que `csvCell` de las reglas de email del auth-server;
//  - BOM UTF-8 al inicio para que Excel detecte la codificación (tildes y eñes);
//  - saltos de línea CRLF; las columnas las define cada pantalla y NUNCA incluyen secretos ni hashes.
import { ApiError } from "../api/http";
import type { Page } from "../api/parse";

export type CsvValue = string | number | boolean | null | undefined;

/** Tope de filas por exportación: evita descargas sin fin sobre listas enormes. */
export const MAX_EXPORT_ROWS = 10_000;
/** Tope de páginas pedidas (red de seguridad si el servidor devolviera páginas vacías sin fin). */
export const MAX_EXPORT_PAGES = 500;

export const CSV_BOM = "﻿";

const FORMULA_START = /^[=+\-@\t\r]/;

/** Protege una celda contra la inyección de fórmulas y la entrecomilla si hace falta. */
export function csvCell(value: CsvValue): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return /[",\r\n\t]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

export interface CsvColumn<T> {
  readonly header: string;
  readonly value: (row: T) => CsvValue;
}

/** Documento CSV completo (con BOM): encabezados y una línea por fila. */
export function toCsv<T>(columns: readonly CsvColumn<T>[], rows: readonly T[]): string {
  const lines = [
    columns.map((c) => csvCell(c.header)).join(","),
    ...rows.map((r) => columns.map((c) => csvCell(c.value(r))).join(",")),
  ];
  return `${CSV_BOM}${lines.join("\r\n")}\r\n`;
}

export interface Collected<T> {
  readonly rows: readonly T[];
  /** Había más filas que el tope: lo exportado es un prefijo de lo filtrado. */
  readonly truncated: boolean;
}

/** Esperas (ms) ante un 429 al recorrer páginas: la exportación respeta el rate limit del servidor. */
export const EXPORT_RETRY_DELAYS_MS: readonly number[] = [1_000, 2_000, 4_000, 8_000];

const wait = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

/** Pide una página; ante un 429 espera con retroceso y reintenta (otros errores se propagan). */
async function loadWithBackoff<T>(
  load: (cursor: string | undefined) => Promise<Page<T>>,
  cursor: string | undefined,
  delays: readonly number[],
  sleep: (ms: number) => Promise<void>,
): Promise<Page<T>> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await load(cursor);
    } catch (e: unknown) {
      const delay = delays[attempt];
      if (!(e instanceof ApiError) || e.status !== 429 || delay === undefined) throw e;
      await sleep(delay);
    }
  }
}

/** Recorre las páginas de una lista paginada hasta agotarla o llegar a `max` filas. */
export async function collectPages<T>(
  load: (cursor: string | undefined) => Promise<Page<T>>,
  max: number = MAX_EXPORT_ROWS,
  delays: readonly number[] = EXPORT_RETRY_DELAYS_MS,
  sleep: (ms: number) => Promise<void> = wait,
): Promise<Collected<T>> {
  const rows: T[] = [];
  let cursor: string | undefined;
  for (let pages = 0; pages < MAX_EXPORT_PAGES; pages += 1) {
    const p = await loadWithBackoff(load, cursor, delays, sleep);
    for (const item of p.items) {
      if (rows.length >= max) return { rows, truncated: true };
      rows.push(item);
    }
    if (p.nextCursor === null) return { rows, truncated: false };
    if (rows.length >= max) return { rows, truncated: true };
    cursor = p.nextCursor;
  }
  return { rows, truncated: true };
}

/** Nombre de archivo seguro con fecha: `usuarios-2026-03-01.csv`. */
export function csvFilename(base: string, now: Date = new Date()): string {
  const safe = base.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 60);
  return `${safe}-${now.toISOString().slice(0, 10)}.csv`;
}
