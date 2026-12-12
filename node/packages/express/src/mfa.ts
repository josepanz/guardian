// Subpath `/mfa`: step-up RFC 9470 sobre la identidad que ya dejó otro middleware (o Passport en
// `req.user`). Si no alcanza: 401 con `WWW-Authenticate: error="insufficient_user_authentication"`.
// Sin identidad, o sin `acr`/`auth_time` en ella, no cumple (fallo cerrado).
import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  AccessError,
  AuthenticationError,
  authorize,
  type StepUpNeed,
} from "@josepanz/guardian-core";
import { getPrincipal } from "./principal.js";
import { deny } from "./respond.js";

export function stepUp(need: StepUpNeed): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const principal = getPrincipal(req);
    try {
      if (principal === undefined) throw new AuthenticationError("NO_PRINCIPAL");
      authorize(
        principal,
        {
          ...(need.acr === undefined ? {} : { acr: need.acr }),
          ...(need.maxAge === undefined ? {} : { maxAge: need.maxAge }),
        },
        Math.floor(Date.now() / 1000),
      );
      next();
    } catch (e) {
      if (e instanceof AccessError) deny(res, e);
      else next(e);
    }
  };
}
