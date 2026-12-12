// Subpath `/captcha`: middleware que confirma el token (`X-Captcha-Token`) contra `siteverify`.
// Fallo cerrado: sin token, sin secreta, rechazo o servidor caído no pasan. Montarlo DESPUÉS de
// CSRF/Origin, para no quemar un token de un solo uso con una request inválida.
import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  AccessError,
  captchaTokenOf,
  guardianRequestFrom,
  verifyCaptchaSiteverify,
  type CaptchaVerifyOptions,
} from "@josepanz/guardian-core";
import { deny } from "./respond.js";

export function captcha(options: CaptchaVerifyOptions): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const g = guardianRequestFrom(req);
    verifyCaptchaSiteverify(options, { token: captchaTokenOf(g), remoteIp: g.ip }).then(
      () => {
        next();
      },
      (e: unknown) => {
        if (e instanceof AccessError) deny(res, e);
        else next(e);
      },
    );
  };
}
