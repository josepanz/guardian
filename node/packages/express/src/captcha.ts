// Subpath `/captcha`: middleware que confirma el token (`X-Captcha-Token`) contra `siteverify`.
// Fallo cerrado: sin token, sin secreta, rechazo o servidor caído no pasan. Montarlo DESPUÉS de
// CSRF/Origin, para no quemar un token de un solo uso con una request inválida.
import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  AccessError,
  captchaTokenOf,
  checkCaptcha,
  guardianRequestFrom,
  parseGuardianMode,
  routeLabel,
  verifyCaptchaSiteverify,
  type CaptchaVerifyOptions,
  type GuardianLog,
  type GuardianMode,
} from "@josepanz/guardian-core";
import { deny } from "./respond.js";

export interface CaptchaMiddlewareOptions extends CaptchaVerifyOptions {
  /** `off` | `shadow` | `enforce` (default `enforce`). `shadow` consulta, registra y nunca rechaza. */
  readonly mode?: GuardianMode;
  /** Destino de los eventos de `shadow` (default: una línea JSON por evento en stderr). */
  readonly log?: GuardianLog;
}

export function captcha(options: CaptchaMiddlewareOptions): RequestHandler {
  const mode = parseGuardianMode(options.mode); // inválido: lanza al armar
  return (req: Request, res: Response, next: NextFunction): void => {
    const g = guardianRequestFrom(req);
    const route = (req as { route?: { path?: unknown } }).route;
    checkCaptcha({
      mode,
      route: routeLabel(
        g.method,
        g.target,
        typeof route?.path === "string" ? route.path : undefined,
      ),
      log: options.log,
      verify: () =>
        verifyCaptchaSiteverify(options, {
          token: captchaTokenOf(g),
          remoteIp: g.ip,
          userAgent: req.get("user-agent"),
        }),
    }).then(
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
