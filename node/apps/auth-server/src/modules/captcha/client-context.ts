// User-Agent de la solicitud en curso. Patrón: ambient context (AsyncLocalStorage), como el traceId:
// el controlador lo fija una vez y el servicio lo lee solo si el sitio activó guardar el UA en los
// eventos, sin pasarlo por cada capa. Nunca se usa para decidir acceso.
import { AsyncLocalStorage } from "node:async_hooks";

const storage = new AsyncLocalStorage<{ readonly userAgent: string | undefined }>();

export function runWithClientUserAgent<T>(userAgent: string | undefined, fn: () => T): T {
  return storage.run({ userAgent }, fn);
}

export function currentClientUserAgent(): string | undefined {
  return storage.getStore()?.userAgent;
}
