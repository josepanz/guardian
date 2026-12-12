// Middleware de contexto: asigna `traceId` (propio o de `traceparent`) y lo devuelve en
// `X-Trace-Id`. Patrón: middleware de correlación; no autentica ni decide nada de seguridad.
import type { NextFunction, Request, Response } from "express";
import { runWithContext, traceIdFrom } from "./request-context";

export function requestContextMiddleware(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers["traceparent"];
  const traceId = traceIdFrom(typeof header === "string" ? header : undefined);
  res.setHeader("X-Trace-Id", traceId);
  runWithContext({ traceId }, next);
}
