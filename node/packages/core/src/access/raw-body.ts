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
