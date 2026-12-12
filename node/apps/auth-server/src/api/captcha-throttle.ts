// Rate limit propio del captcha. Patrón: `@Throttle` con límite leído de la app Express (lo fija
// `configureApp` desde CAPTCHA_*_RATE_LIMIT), por minuto e IP, independiente del límite global y del
// de formularios. Una familia por costo: emitir, resolver/canjear y verificar desde el backend.
import type { ExecutionContext } from "@nestjs/common";
import type { Request } from "express";
import { CAPTCHA_LIMITS_SETTING } from "../bootstrap/configure-app";

type Family = "issue" | "redeem" | "siteverify";

export const captchaThrottle = (family: Family) => ({
  default: {
    ttl: 60_000,
    limit: (ctx: ExecutionContext): number => {
      const limits: unknown = ctx
        .switchToHttp()
        .getRequest<Request>()
        .app.get(CAPTCHA_LIMITS_SETTING);
      const value =
        typeof limits === "object" && limits !== null
          ? (limits as Readonly<Record<string, unknown>>)[family]
          : undefined;
      return typeof value === "number" ? value : 10;
    },
  },
});
