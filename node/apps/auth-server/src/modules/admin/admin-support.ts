// Utilidades compartidas de la API de administración. Patrón: helpers puros — paginación por
// cursor (id UUID v7, ordena por tiempo; el cursor viaja opaco en base64url), tope de página y
// error 404 uniforme (anti-BOLA: "no existe" y "no es tuyo" son indistinguibles).
import { NotFoundException } from "@nestjs/common";

export const DEFAULT_PAGE = 50;
export const MAX_PAGE = 100;

export interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor: string | null;
}

export function pageLimit(raw: number | undefined): number {
  return Math.min(Math.max(raw ?? DEFAULT_PAGE, 1), MAX_PAGE);
}

export function decodeCursor(cursor: string | undefined): string | undefined {
  if (cursor === undefined || cursor === "") return undefined;
  try {
    const id = Buffer.from(cursor, "base64url").toString("utf8");
    return /^[0-9a-f-]{36}$/.test(id) ? id : undefined;
  } catch {
    return undefined;
  }
}

/** Arma la página a partir de `limit + 1` filas ordenadas por `id` ascendente. */
export function toPage<R extends { id: string }, T>(
  rows: readonly R[],
  limit: number,
  map: (row: R) => T,
): Page<T> {
  const items = rows.slice(0, limit);
  const last = rows.length > limit ? items.at(-1) : undefined;
  return {
    items: items.map(map),
    nextCursor: last === undefined ? null : Buffer.from(last.id, "utf8").toString("base64url"),
  };
}

export function notFound(): never {
  throw new NotFoundException();
}

export function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}
