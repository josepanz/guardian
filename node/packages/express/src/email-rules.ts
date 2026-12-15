// Middleware de reglas de email para Express (opcional). Patrón: factory de middleware — lee el email
// de la request (por defecto `req.body.email`), lo valida con el `EmailRulesClient` del core y, si no
// está permitido, responde 422 `{ "error": "email_not_allowed" }` SIN revelar regla ni motivo. En modo
// `shadow` del cliente nunca bloquea. Va DESPUÉS del body parser y antes del handler.
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { EmailNotAllowedError, type EmailRulesClient } from "@josepanz/guardian-core";

export interface EmailRulesMiddlewareOptions {
  readonly client: EmailRulesClient;
  /** Código del ruleset del tenant (p. ej. `alta-usuarios`). */
  readonly ruleset: string;
  /** Extrae el email; default `req.body.email`. Cualquier cosa que no sea string se trata como inválida. */
  readonly email?: (req: Request) => unknown;
}

const defaultEmail = (req: Request): unknown =>
  typeof req.body === "object" && req.body !== null
    ? (req.body as Record<string, unknown>).email
    : undefined;

export function emailRules(options: EmailRulesMiddlewareOptions): RequestHandler {
  const read = options.email ?? defaultEmail;
  return (req: Request, res: Response, next: NextFunction): void => {
    const raw = read(req);
    options.client
      .assertAllowed(options.ruleset, typeof raw === "string" ? raw : "")
      .then(() => {
        next();
      })
      .catch((e: unknown) => {
        if (e instanceof EmailNotAllowedError) {
          res.status(422).json({ error: "email_not_allowed" });
          return;
        }
        next(e);
      });
  };
}
