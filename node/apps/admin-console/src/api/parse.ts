// Lectura defensiva de las respuestas de la API. Patrón: combinadores de parseo — cada campo se
// valida con un type guard; un objeto que no cumple el esquema se descarta, nunca se castea. La UI
// trabaja con tipos que ya pasaron por acá, no con `unknown` ni con `any`.
export type Json = Readonly<Record<string, unknown>>;
export type Parser<T> = (v: unknown) => T | undefined;

export const isRecord = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export const str: Parser<string> = (v) => (typeof v === "string" ? v : undefined);
export const strOrNull: Parser<string | null> = (v) =>
  v === null ? null : typeof v === "string" ? v : undefined;
export const bool: Parser<boolean> = (v) => (typeof v === "boolean" ? v : undefined);
export const num: Parser<number> = (v) => (typeof v === "number" ? v : undefined);
export const numOrNull: Parser<number | null> = (v) =>
  v === null ? null : typeof v === "number" ? v : undefined;
export const strings: Parser<readonly string[]> = (v) =>
  Array.isArray(v) && v.every((x) => typeof x === "string") ? v : undefined;
export const record: Parser<Json> = (v) => (isRecord(v) ? v : undefined);
/** Valor opcional con default: ausente o inválido da el default (nunca falla el objeto). */
export const withDefault =
  <T>(p: Parser<T>, fallback: T): Parser<T> =>
  (v) =>
    p(v) ?? fallback;

type Schema<T> = { readonly [K in keyof T]-?: Parser<T[K]> };

/** Parser de objeto: todos los campos del esquema deben parsear, si no el resultado es `undefined`. */
export function obj<T extends object>(schema: Schema<T>): Parser<T> {
  return (v) => {
    if (!isRecord(v)) return undefined;
    const out: Record<string, unknown> = {};
    for (const [key, parse] of Object.entries<Parser<unknown>>(schema)) {
      const value = parse(v[key]);
      if (value === undefined) return undefined;
      out[key] = value;
    }
    return out as T;
  };
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor: string | null;
}

/** Página `{ items, nextCursor }`; descarta los ítems que no parsean. */
export function page<T>(parse: Parser<T>): Parser<Page<T>> {
  return (v) => {
    if (!isRecord(v) || !Array.isArray(v.items)) return undefined;
    const items = (v.items as unknown[]).flatMap((i) => {
      const parsed = parse(i);
      return parsed === undefined ? [] : [parsed];
    });
    return { items, nextCursor: typeof v.nextCursor === "string" ? v.nextCursor : null };
  };
}

/** Lista simple `{ items: [...] }`. */
export function items<T>(parse: Parser<T>): Parser<readonly T[]> {
  return (v) => page(parse)(v)?.items;
}

/** Arreglo de objetos del mismo tipo; un solo elemento inválido invalida el campo (la UI no adivina). */
export const arrayOf =
  <T>(p: Parser<T>): Parser<readonly T[]> =>
  (v) => {
    if (!Array.isArray(v)) return undefined;
    const out: T[] = [];
    for (const x of v as unknown[]) {
      const parsed = p(x);
      if (parsed === undefined) return undefined;
      out.push(parsed);
    }
    return out;
  };
