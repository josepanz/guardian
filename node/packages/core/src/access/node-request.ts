// Conversión de una request HTTP de Node (Express/Nest sobre Express) al `GuardianRequest` neutral.
// Patrón: adapter estructural (sin importar tipos de ningún framework). `rawBody` lo deja el
// middleware de captura; si no existe y el método no lleva cuerpo, se usa el cuerpo vacío.
import type { GuardianRequest } from "./pipeline.js";

export interface NodeRequestLike {
  readonly method: string;
  readonly originalUrl?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly rawHeaders?: readonly string[] | undefined;
  readonly ip?: string | undefined;
  readonly rawBody?: Uint8Array | undefined;
  readonly socket?: { readonly remoteAddress?: string | undefined };
}

const BODYLESS = new Set(["GET", "HEAD", "DELETE", "OPTIONS"]);

export function guardianRequestFrom(req: NodeRequestLike): GuardianRequest {
  const hasBody =
    req.headers["content-length"] !== undefined && req.headers["content-length"] !== "0"
      ? true
      : req.headers["transfer-encoding"] !== undefined;
  const body =
    req.rawBody ?? (BODYLESS.has(req.method) && !hasBody ? new Uint8Array(0) : undefined);
  return {
    method: req.method,
    target: req.originalUrl ?? req.url ?? "/",
    headers: req.headers,
    rawHeaders: req.rawHeaders,
    body,
    ip: req.ip ?? req.socket?.remoteAddress,
  };
}
