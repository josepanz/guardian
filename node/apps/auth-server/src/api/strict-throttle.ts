// Límite por minuto de los endpoints públicos de formularios y de MFA. Patrón: configuración
// compartida de `@Throttle` — el valor sale de `FORM_THROTTLE_LIMIT` (guardado en la app Express
// por `configureApp`), más estricto que el límite global.
import type { ExecutionContext } from "@nestjs/common";
import type { Request } from "express";
import { FORM_LIMIT_SETTING } from "../bootstrap/configure-app";

export const STRICT = {
  default: {
    ttl: 60_000,
    limit: (ctx: ExecutionContext): number => {
      const value: unknown = ctx.switchToHttp().getRequest<Request>().app.get(FORM_LIMIT_SETTING);
      return typeof value === "number" ? value : 10;
    },
  },
};
