// Captura del cuerpo crudo para GRS-1 (hash del cuerpo EXACTO, cualquier content-type: JSON,
// formularios, multipart o binario). Patrón: función pura sobre un stream async; el límite evita
// agotar memoria y se aplica ANTES de acumular. Lo usan los adapters Express/NestJS y el auth-server.
import { UnavailableError } from "./errors.js";

export class BodyTooLargeError extends Error {
  constructor() {
    super("BODY_TOO_LARGE");
    this.name = "BodyTooLargeError";
  }
}

export async function readRawBody(
  stream: AsyncIterable<Uint8Array | string>,
  limitBytes: number,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of stream) {
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk);
      size += buf.length;
      if (size > limitBytes) throw new BodyTooLargeError();
      chunks.push(buf);
    }
  } catch (e) {
    if (e instanceof BodyTooLargeError) throw e;
    throw new UnavailableError("BODY_READ_FAILED", e);
  }
  return Buffer.concat(chunks, size);
}

/** Tipos que los body parsers estándar (`json`, `urlencoded`) ya cubren con `rawBodySaver`. */
const PARSED_TYPES =
  /^\s*(application\/(json|[a-z0-9.+-]+\+json)|application\/x-www-form-urlencoded)/i;

/** `verify` de `express.json()` y `express.urlencoded()`: conserva los bytes exactos en `req.rawBody`. */
export function rawBodySaver(req: object, _res: unknown, buf: Uint8Array): void {
  Object.defineProperty(req, "rawBody", { value: Buffer.from(buf), enumerable: false });
}

interface RawBodyRequest extends AsyncIterable<Uint8Array | string> {
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  rawBody?: Uint8Array;
}

/**
 * Middleware (Express/Nest sobre Express) que captura el cuerpo crudo de las requests firmadas con
 * GRS-1 cuyo content-type NO es JSON ni urlencoded (multipart, binario, texto...): esos los cubre
 * `rawBodySaver`. Va ANTES de cualquier body parser. Excede el límite: 413; fallo de lectura: 400.
 */
export function grsRawBodyMiddleware(o: {
  readonly limitBytes: number;
}): (
  req: RawBodyRequest,
  res: { status(code: number): { end(): unknown } },
  next: (err?: unknown) => void,
) => void {
  return (req, res, next) => {
    const auth = req.headers.authorization;
    const type = req.headers["content-type"];
    const needs =
      typeof auth === "string" &&
      auth.startsWith("GRS1-") &&
      req.rawBody === undefined &&
      !(typeof type === "string" && PARSED_TYPES.test(type));
    if (!needs) {
      next();
      return;
    }
    readRawBody(req, o.limitBytes).then(
      (buf) => {
        Object.defineProperty(req, "rawBody", { value: buf, enumerable: false });
        next();
      },
      (e: unknown) => {
        res.status(e instanceof BodyTooLargeError ? 413 : 400).end();
      },
    );
  };
}
