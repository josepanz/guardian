// Parser JSON estricto: rechaza claves duplicadas (GCT-1 §3, TOKENS §1.1) y distingue enteros de
// flotantes (un `1.0` no es entero, como en la referencia). Patrón: recursive descent mínimo.
import { fail } from "./errors.js";

/** Número no entero (`1.5`, `1e3`, `1.0`): nunca pasa un chequeo `isInt`. */
export class JsonFloat {
  constructor(readonly text: string) {}
}

export type JsonValue =
  null | boolean | number | string | JsonFloat | JsonValue[] | { [k: string]: JsonValue };

export type JsonObject = { [k: string]: JsonValue };

export function isJsonObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof JsonFloat);
}

export function parseStrictJson(text: string): JsonValue {
  let i = 0;
  const ws = (): void => {
    while (i < text.length && " \t\n\r".includes(text.charAt(i))) i++;
  };
  const value = (depth: number): JsonValue => {
    if (depth > 64) return fail("BAD_JSON");
    ws();
    const c = text.charAt(i);
    if (c === "{") return object(depth);
    if (c === "[") return array(depth);
    if (c === '"') return string();
    if (text.startsWith("true", i)) return ((i += 4), true);
    if (text.startsWith("false", i)) return ((i += 5), false);
    if (text.startsWith("null", i)) return ((i += 4), null);
    return number();
  };
  const number = (): JsonValue => {
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m) return fail("BAD_JSON");
    i += m[0].length;
    if (m[2] !== undefined || m[3] !== undefined) return new JsonFloat(m[0]);
    const n = Number(m[0]);
    return Number.isSafeInteger(n) ? n : new JsonFloat(m[0]);
  };
  const string = (): string => {
    const start = i;
    i++;
    while (i < text.length && text.charAt(i) !== '"') {
      if (text.charAt(i) === "\\") i++;
      i++;
    }
    if (i >= text.length) return fail("BAD_JSON");
    i++;
    try {
      const s: unknown = JSON.parse(text.slice(start, i));
      return typeof s === "string" ? s : fail("BAD_JSON");
    } catch {
      return fail("BAD_JSON");
    }
  };
  const array = (depth: number): JsonValue[] => {
    i++;
    const out: JsonValue[] = [];
    ws();
    if (text.charAt(i) === "]") return (i++, out);
    for (;;) {
      out.push(value(depth + 1));
      ws();
      const c = text.charAt(i++);
      if (c === "]") return out;
      if (c !== ",") return fail("BAD_JSON");
    }
  };
  const object = (depth: number): JsonObject => {
    i++;
    const out: JsonObject = Object.create(null) as JsonObject;
    ws();
    if (text.charAt(i) === "}") return (i++, out);
    for (;;) {
      ws();
      if (text.charAt(i) !== '"') return fail("BAD_JSON");
      const k = string();
      if (Object.hasOwn(out, k)) return fail("BAD_JSON");
      ws();
      if (text.charAt(i++) !== ":") return fail("BAD_JSON");
      Object.defineProperty(out, k, {
        value: value(depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      ws();
      const c = text.charAt(i++);
      if (c === "}") return out;
      if (c !== ",") return fail("BAD_JSON");
    }
  };
  const v = value(0);
  ws();
  if (i !== text.length) return fail("BAD_JSON");
  return v;
}

/** Decodifica bytes UTF-8 (estricto) y parsea; cualquier fallo es `BAD_JSON`. */
export function parseStrictJsonBytes(b: Uint8Array): JsonValue {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return fail("BAD_JSON");
  }
  return parseStrictJson(text);
}
