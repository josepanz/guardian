// Guardas de los cuerpos JSON. Patrón: verificación barata sobre los bytes crudos, ANTES de que
// body-parser, class-transformer o class-validator recorran el árbol:
//  - anidamiento: un cuerpo con miles de `[` anidados provoca `RangeError` (desbordamiento de pila) y
//    terminaba en un 500;
//  - NUL: una cadena con `\u0000` llega a PostgreSQL, que no admite el byte 0x00 en texto, y
//    terminaba en un 500.
// Es una verificación léxica (cuenta `[` y `{` fuera de las cadenas y mira los escapes), no parsea el JSON.
import type { IncomingMessage, ServerResponse } from "node:http";
import { rawBodySaver } from "@josepanz/guardian-core";

/** Ninguna API de guardian necesita más de unos pocos niveles; 32 deja margen de sobra. */
export const MAX_JSON_DEPTH = 32;

export class JsonRejectedError extends Error {
  /** body-parser respeta `status` y `expose` de los errores del `verify`. */
  readonly status = 400;
  readonly statusCode = 400;
  readonly expose = false;
  constructor(readonly type: "entity.too.deep" | "entity.nul") {
    super(
      type === "entity.nul"
        ? "El cuerpo JSON contiene un carácter NUL"
        : "El cuerpo JSON supera el anidamiento permitido",
    );
    this.name = "JsonRejectedError";
  }
}

/** Alias de compatibilidad con el nombre anterior. */
export const JsonTooDeepError = JsonRejectedError;

/** Lanza `JsonRejectedError` si el JSON (bytes UTF-8) anida más de `max` niveles o trae un NUL. */
export function assertJsonDepth(buf: Uint8Array, max: number = MAX_JSON_DEPTH): void {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i] ?? 0;
    if (byte === 0x00) throw new JsonRejectedError("entity.nul");
    if (inString) {
      if (escaped) {
        escaped = false;
        // `\u0000` (cualquier mayúscula/minúscula): el NUL escapado es igual de inválido para la base.
        if (
          (byte === 0x75 || byte === 0x55) &&
          buf[i + 1] === 0x30 &&
          buf[i + 2] === 0x30 &&
          buf[i + 3] === 0x30 &&
          buf[i + 4] === 0x30
        ) {
          throw new JsonRejectedError("entity.nul");
        }
      } else if (byte === 0x5c) escaped = true;
      else if (byte === 0x22) inString = false;
      continue;
    }
    if (byte === 0x22) inString = true;
    else if (byte === 0x5b || byte === 0x7b) {
      depth += 1;
      if (depth > max) throw new JsonRejectedError("entity.too.deep");
    } else if (byte === 0x5d || byte === 0x7d) depth -= 1;
  }
}

/** `verify` del parser JSON: tope de profundidad y, después, el guardado del cuerpo crudo para GRS-1. */
export function jsonVerify(req: IncomingMessage, res: ServerResponse, buf: Buffer): void {
  assertJsonDepth(buf);
  rawBodySaver(req, res, buf);
}
