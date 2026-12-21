// Middleware de ejemplo sobre node:http (sin framework). Con Express es la misma lógica en un (req, res, next).
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  AuthError,
  createVerifier,
  requireAcr,
  requirePermission,
  type AccessClaims,
} from "./verifier.js";

const verify = createVerifier();
const BEARER = /^Bearer ([A-Za-z0-9._~+/=-]{20,16384})$/;

function fail(res: ServerResponse, e: unknown): void {
  if (e instanceof AuthError) {
    res.setHeader("WWW-Authenticate", e.wwwAuthenticate ?? 'Bearer realm="api"');
    res.statusCode = e.status;
    res.end();
    return;
  }
  res.statusCode = 503; // JWKS inaccesible: falla cerrado, sin detalles
  res.end();
}

async function authenticate(req: IncomingMessage): Promise<AccessClaims> {
  const header = req.headers.authorization ?? "";
  const m = BEARER.exec(header);
  if (m?.[1] === undefined) throw new AuthError(401);
  return verify(m[1]);
}

export function createApi(): Server {
  return createServer((req, res) => {
    void (async () => {
      try {
        const claims = await authenticate(req);
        if (req.url === "/orders" && req.method === "GET") {
          requirePermission(claims, "orders:read");
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ subject: claims.sub }));
        } else if (req.url === "/orders/refund" && req.method === "POST") {
          requirePermission(claims, "orders:refund");
          requireAcr(claims, "urn:guardian:acr:2", 300); // acción crítica: MFA y autenticación reciente
          res.statusCode = 204;
          res.end();
        } else {
          res.statusCode = 404;
          res.end();
        }
      } catch (e) {
        fail(res, e);
      }
    })();
  });
}
