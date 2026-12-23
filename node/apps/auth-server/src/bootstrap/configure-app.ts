// Configuración HTTP compartida por `main.ts` y los e2e (misma app, mismo comportamiento).
// Seguridad por defecto: helmet con CSP estricta (API sin contenido activo), CORS por allowlist,
// límite de body, `trust proxy` solo con CIDR explícitos, validación whitelist/forbidNonWhitelisted
// y `Cache-Control: no-store` salvo lo que cada endpoint declara explícitamente.
import { ValidationPipe } from "@nestjs/common";
import type { NestExpressApplication } from "@nestjs/platform-express";
import type { NextFunction, Request, Response } from "express";
import helmet from "helmet";
import { grsRawBodyMiddleware, rawBodySaver } from "@josepanz/guardian-core";
import { jsonVerify } from "../common/http/json-depth";
import { rejectNulMiddleware } from "../common/http/reject-nul.middleware";
import { createCorsMiddleware } from "../common/http/cors.middleware";
import { requestContextMiddleware } from "../common/http/request-context.middleware";
import type { AppConfig } from "../core/config";
import { createStaticUiMiddleware } from "./static-ui";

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
  app.use(rejectNulMiddleware);
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  // Modo un solo servicio (opt-in): las UIs compiladas, en el mismo origen y con su propia CSP.
  if (config.ui.enabled) app.use(createStaticUiMiddleware(config.ui));
  // GRS-1 firma el hash del cuerpo EXACTO: JSON (con tope de anidamiento) y urlencoded lo conservan con
  // `rawBodySaver` (verify del parser) y cualquier otro content-type (multipart, binario...) lo captura este middleware,
  // que va ANTES de los parsers y solo actúa en requests firmadas con GRS-1.
  app.use(grsRawBodyMiddleware({ limitBytes: config.http.bodyLimitBytes }));
  app.useBodyParser("json", { limit: config.http.bodyLimitBytes, verify: jsonVerify });
  app.useBodyParser("urlencoded", {
    limit: config.http.bodyLimitBytes,
    extended: false,
    verify: rawBodySaver,
  });
  app.useGlobalPipes(
    new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }),
  );
  app.enableShutdownHooks();
}
