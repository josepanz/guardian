// CORS por allowlist (TOKENS §5). Patrón: adapter sobre `corsHeaders` del core — la política vive
// en el core; acá solo se aplica. Jamás se refleja un origen no registrado ni se usa `*` con
// credenciales. Excepción acotada: `/.well-known/*` es público y sin cookies, se sirve con `*`.
import { corsHeaders } from "@josepanz/guardian-core";
import type { NextFunction, Request, RequestHandler, Response } from "express";

const PREFLIGHT_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS";
const PREFLIGHT_HEADERS =
  "Authorization, Content-Type, If-Match, X-CSRF-Token, X-Change-Reason, DPoP";

export function createCorsMiddleware(allowedOrigins: readonly string[]): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.path.startsWith("/.well-known/")) {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Vary", "Origin");
      if (req.method === "OPTIONS") {
        res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
        res.status(204).end();
        return;
      }
      next();
      return;
    }
    const origin = req.headers.origin;
    const headers = corsHeaders(typeof origin === "string" ? origin : undefined, allowedOrigins);
    for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
    const allowed = headers["Access-Control-Allow-Origin"] !== undefined;
    if (allowed) res.setHeader("Access-Control-Expose-Headers", "ETag");
    if (
      req.method === "OPTIONS" &&
      typeof req.headers["access-control-request-method"] === "string"
    ) {
      if (allowed) {
        res.setHeader("Access-Control-Allow-Methods", PREFLIGHT_METHODS);
        res.setHeader("Access-Control-Allow-Headers", PREFLIGHT_HEADERS);
        res.setHeader("Access-Control-Max-Age", "600");
      }
      res.status(allowed ? 204 : 403).end();
      return;
    }
    next();
  };
}
