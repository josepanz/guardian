// Respuesta de error genérica. Patrón: traducción única de `AccessError` a HTTP. Nunca expone el
// motivo interno (anti-enumeración); el desafío RFC 9470 va en `WWW-Authenticate`.
import type { Response } from "express";
import type { AccessError } from "@josepanz/guardian-core";

const BODY = { 401: "unauthorized", 403: "forbidden", 503: "unavailable" } as const;

export function deny(res: Response, e: AccessError): void {
  if (e.wwwAuthenticate !== undefined) res.setHeader("WWW-Authenticate", e.wwwAuthenticate);
  res.status(e.status).json({ error: BODY[e.status] });
}
