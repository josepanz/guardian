// Subpath `/bff`: sesión BFF para `guardian-react` sobre Express. Patrón: adapter delgado sobre
// `BffSession` del core (cookies `__Host-`/`__Secure-`, CSRF, Origin y refresh viven allí). Se monta
// en la ruta de sesión: `app.use("/v1/session", bff(options))` atiende `GET /`, `GET /csrf`,
// `POST /refresh` y `POST /logout`. Las respuestas no se cachean y nunca llevan un token.
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { BffSession, type BffOptions } from "@josepanz/guardian-core";

export { BffSession };
export type { BffOptions };

export function bff(options: BffOptions | BffSession): RequestHandler {
  const session = options instanceof BffSession ? options : new BffSession(options);
  return (req: Request, res: Response, next: NextFunction): void => {
    session.handle({ method: req.method, headers: req.headers }, req.path).then(
      (r) => {
        res.setHeader("Cache-Control", "no-store");
        if (r.setCookie.length > 0) res.setHeader("Set-Cookie", [...r.setCookie]);
        res.status(r.status);
        if (r.body === undefined) res.end();
        else res.json(r.body);
      },
      (e: unknown) => {
        next(e);
      },
    );
  };
}
