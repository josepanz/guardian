// Configuración del motor de captcha (oleada 9). Patrón: fragmento del esquema Joi + constructor
// de la sección tipada, separados de env.schema.ts para que ese archivo no crezca sin límite.
// Función pura: recibe el entorno ya validado, nunca lee `process.env`.
import Joi from "joi";
import type { CaptchaConfig } from "./app-config";

export const captchaKeys = {
  CAPTCHA_TOKEN_TTL_SECONDS: Joi.number().integer().min(30).max(600).default(300),
  CAPTCHA_CHALLENGE_TTL_SECONDS: Joi.number().integer().min(30).max(600).default(180),
  CAPTCHA_SECRET_GRACE_SECONDS: Joi.number().integer().min(0).max(2_592_000).default(86_400),
  CAPTCHA_SITEKEY_GRACE_SECONDS: Joi.number().integer().min(0).max(2_592_000).default(86_400),
  CAPTCHA_FAILURE_WINDOW_SECONDS: Joi.number().integer().min(60).max(86_400).default(900),
  CAPTCHA_METRICS_RETENTION_DAYS: Joi.number().integer().min(1).max(365).default(30),
  CAPTCHA_EVENTS_RETENTION_DAYS: Joi.number().integer().min(1).max(365).default(30),
  CAPTCHA_ISSUE_RATE_LIMIT: Joi.number().integer().min(1).max(100_000).default(30),
  CAPTCHA_REDEEM_RATE_LIMIT: Joi.number().integer().min(1).max(100_000).default(60),
  CAPTCHA_SITEVERIFY_RATE_LIMIT: Joi.number().integer().min(1).max(100_000).default(300),
};

type Env = Readonly<Record<string, unknown>>;

export function buildCaptchaConfig(env: Env): CaptchaConfig {
  return {
    tokenTtlSeconds: env.CAPTCHA_TOKEN_TTL_SECONDS as number,
    challengeTtlSeconds: env.CAPTCHA_CHALLENGE_TTL_SECONDS as number,
    secretGraceSeconds: env.CAPTCHA_SECRET_GRACE_SECONDS as number,
    siteKeyGraceSeconds: env.CAPTCHA_SITEKEY_GRACE_SECONDS as number,
    failureWindowSeconds: env.CAPTCHA_FAILURE_WINDOW_SECONDS as number,
    metricsRetentionDays: env.CAPTCHA_METRICS_RETENTION_DAYS as number,
    eventsRetentionDays: env.CAPTCHA_EVENTS_RETENTION_DAYS as number,
    issueRateLimit: env.CAPTCHA_ISSUE_RATE_LIMIT as number,
    redeemRateLimit: env.CAPTCHA_REDEEM_RATE_LIMIT as number,
    siteverifyRateLimit: env.CAPTCHA_SITEVERIFY_RATE_LIMIT as number,
  };
}
