// Configuración HTTP compartida por `main.ts` y los e2e (misma app, mismo comportamiento).
// Seguridad por defecto: helmet con CSP estricta (API sin contenido activo), CORS por allowlist,
// límite de body, `trust proxy` solo con CIDR explícitos, validación whitelist/forbidNonWhitelisted
// y `Cache-Control: no-store` salvo lo que cada endpoint declara explícitamente.
import type { IncomingMessage } from "node:http";
import { ValidationPipe } from "@nestjs/common";
import type { NestExpressApplication } from "@nestjs/platform-express";
import type { NextFunction, Request, Response } from "express";
import helmet from "helmet";
import { createCorsMiddleware } from "../common/http/cors.middleware";
import { requestContextMiddleware } from "../common/http/request-context.middleware";
import type { AppConfig } from "../core/config";

/**
 * Conserva el cuerpo crudo de cada request: GRS-1 firma el hash del cuerpo EXACTO y, una vez
 * parseado el JSON, esos bytes ya no se pueden reconstruir (se lee en `req.rawBody`).
 */
function captureRawBody(req: IncomingMessage, _res: unknown, buf: Buffer): void {
  Object.defineProperty(req, "rawBody", { value: Buffer.from(buf), enumerable: false });
}

/** Clave de `app.set` con el límite de los formularios públicos (lo lee `@Throttle`). */
export const FORM_LIMIT_SETTING = "guardian:form-throttle-limit";

/** Clave de `app.set` con los límites por minuto del captcha (lo leen los `@Throttle` propios). */
export const CAPTCHA_LIMITS_SETTING = "guardian:captcha-limits";

export function configureApp(app: NestExpressApplication, config: AppConfig): void {
  app.disable("x-powered-by");
  app.set(
    "trust proxy",
    config.http.trustedProxies.length > 0 ? [...config.http.trustedProxies] : false,
  );

  app.set(FORM_LIMIT_SETTING, config.throttle.formLimit);
  app.set(CAPTCHA_LIMITS_SETTING, {
    issue: config.captcha.issueRateLimit,
    redeem: config.captcha.redeemRateLimit,
    siteverify: config.captcha.siteverifyRateLimit,
  });
  app.use(requestContextMiddleware);
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
      referrerPolicy: { policy: "no-referrer" },
      strictTransportSecurity: config.http.hsts
        ? { maxAge: 63_072_000, includeSubDomains: true }
        : false,
    }),
  );
  app.use(createCorsMiddleware(config.http.corsAllowedOrigins));
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  app.useBodyParser("json", { limit: config.http.bodyLimitBytes, verify: captureRawBody });
  app.useBodyParser("urlencoded", {
    limit: config.http.bodyLimitBytes,
    extended: false,
    verify: captureRawBody,
  });
  app.useGlobalPipes(
    new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }),
  );
  app.enableShutdownHooks();
}
