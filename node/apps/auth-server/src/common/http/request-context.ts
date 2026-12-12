// Contexto por request (traceId) con AsyncLocalStorage. Patrón: ambient context — el filtro de
// errores y el logger leen el `traceId` sin que cada capa lo reciba por parámetro.
import { randomBytes } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";

export interface RequestContext {
  readonly traceId: string;
}

const storage = new AsyncLocalStorage<RequestContext>();

// W3C traceparent: version-traceid-parentid-flags. Solo se toma el trace-id si es válido y no es 0.
const TRACEPARENT = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/;

export function traceIdFrom(traceparent: string | undefined): string {
  const m = traceparent === undefined ? null : TRACEPARENT.exec(traceparent);
  const candidate = m?.[1];
  if (candidate !== undefined && /[1-9a-f]/.test(candidate)) return candidate;
  return randomBytes(16).toString("hex");
}

export function runWithContext<T>(ctx: RequestContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function currentTraceId(): string | undefined {
  return storage.getStore()?.traceId;
}
