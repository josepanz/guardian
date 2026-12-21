// Variables de la oleada 8 (MFA y notificaciones). Patrón: módulo de esquema por área — mantiene
// `env.schema.ts` acotado. Un proveedor sin su configuración mínima NO se arma (queda `undefined`):
// el registro de notificaciones solo ve proveedores configurados y la cadena vacía falla al arrancar.
import Joi from "joi";
import type { MfaConfig, NotificationsConfig } from "./app-config";
import { LOCALES, type Locale } from "./locales";

type Env = Readonly<Record<string, unknown>>;

/** Valor explícito que apaga un canal a propósito (solo SMS; el email no se puede apagar). */
export const NOTIFY_CHANNEL_OFF = "none";

export const NOTIFY_PROVIDER_NAMES = {
  sms: ["twilio", "infobip", "aws-sns", "console"],
  email: ["smtp", "ses", "sendgrid", "console"],
} as const;

const optionalText = (max = 512): Joi.StringSchema => Joi.string().max(max).allow("");

export const mfaNotifyKeys = {
  MFA_DEFAULT_MODE: Joi.string().valid("required", "optional", "off").default("optional"),
  MFA_ISSUER_NAME: Joi.string().max(64).default("guardian"),
  WEBAUTHN_RP_ID: optionalText(253),
  WEBAUTHN_RP_NAME: Joi.string().max(64).default("guardian"),
  WEBAUTHN_ORIGINS: optionalText(2048),
  OTP_COOLDOWN_SECONDS: Joi.number().integer().min(5).max(3600).default(60),
  NOTIFY_SMS_PROVIDERS: optionalText(),
  NOTIFY_EMAIL_PROVIDERS: optionalText(),
  NOTIFY_DEFAULT_PHONE_PREFIX: Joi.string()
    .pattern(/^\+[1-9][0-9]{0,3}$/)
    .allow(""),
  NOTIFY_DEFAULT_LOCALE: Joi.string()
    .valid(...LOCALES)
    .default("es"),
  NOTIFY_EMAIL_FROM: optionalText(254),
  NOTIFY_PROVIDER_TIMEOUT_MS: Joi.number().integer().min(500).max(30_000).default(5000),
  NOTIFY_BREAKER_ERROR_PERCENT: Joi.number().integer().min(1).max(100).default(50),
  NOTIFY_BREAKER_VOLUME: Joi.number().integer().min(1).max(1000).default(5),
  NOTIFY_BREAKER_RESET_MS: Joi.number().integer().min(100).max(3_600_000).default(30_000),
  TWILIO_ACCOUNT_SID: optionalText(64),
  TWILIO_AUTH_TOKEN: optionalText(128),
  TWILIO_FROM: optionalText(32),
  INFOBIP_BASE_URL: optionalText(),
  INFOBIP_API_KEY: optionalText(256),
  INFOBIP_FROM: optionalText(32),
  AWS_SNS_REGION: optionalText(32),
  AWS_SNS_SENDER_ID: optionalText(11),
  SMTP_HOST: optionalText(253),
  SMTP_PORT: Joi.number().port().default(587),
  SMTP_SECURE: Joi.boolean().default(false),
  SMTP_USER: optionalText(254),
  SMTP_PASSWORD: optionalText(256),
  SES_REGION: optionalText(32),
  SENDGRID_API_KEY: optionalText(256),
};

const csv = (value: string): string[] =>
  value
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s !== "");

function chain(
  raw: string | undefined,
  allowed: readonly string[],
  name: string,
  problems: string[],
  canBeOff: boolean,
): readonly string[] | undefined {
  if (raw === undefined) return undefined;
  const list = csv(raw);
  if (list.includes(NOTIFY_CHANNEL_OFF)) {
    if (!canBeOff) {
      problems.push(
        `${name}: none no se admite (el email sirve a la verificación y al restablecimiento de contraseña)`,
      );
    } else if (list.length > 1) {
      problems.push(`${name}: none no se combina con otros proveedores`);
    }
    return [];
  }
  if (!list.every((p) => allowed.includes(p))) {
    problems.push(`${name}: proveedores válidos ${allowed.join(", ")}`);
  }
  return list;
}

export function buildMfaConfig(
  env: Env,
  loginUiUrl: string,
  str: (k: string) => string | undefined,
  problems: string[],
): MfaConfig {
  const ui = new URL(loginUiUrl);
  const origins = csv(str("WEBAUTHN_ORIGINS") ?? "").map((o) => {
    try {
      return new URL(o).origin;
    } catch {
      problems.push("WEBAUTHN_ORIGINS: origen inválido");
      return o;
    }
  });
  return {
    defaultMode: env.MFA_DEFAULT_MODE as MfaConfig["defaultMode"],
    issuerName: env.MFA_ISSUER_NAME as string,
    otpCooldownSeconds: env.OTP_COOLDOWN_SECONDS as number,
    webauthn: {
      rpId: str("WEBAUTHN_RP_ID") ?? ui.hostname,
      rpName: env.WEBAUTHN_RP_NAME as string,
      origins: origins.length > 0 ? origins : [ui.origin],
    },
  };
}

export function buildNotificationsConfig(
  env: Env,
  str: (k: string) => string | undefined,
  problems: string[],
): NotificationsConfig {
  const smtpHost = str("SMTP_HOST");
  const smtpUser = str("SMTP_USER");
  const twilioSid = str("TWILIO_ACCOUNT_SID");
  const twilioToken = str("TWILIO_AUTH_TOKEN");
  const twilioFrom = str("TWILIO_FROM");
  const infobipUrl = str("INFOBIP_BASE_URL");
  const infobipKey = str("INFOBIP_API_KEY");
  const snsRegion = str("AWS_SNS_REGION");
  const sesRegion = str("SES_REGION");
  const sendgridKey = str("SENDGRID_API_KEY");
  const from = str("NOTIFY_EMAIL_FROM");
  if (
    (smtpHost !== undefined || sesRegion !== undefined || sendgridKey !== undefined) &&
    from === undefined
  ) {
    problems.push("NOTIFY_EMAIL_FROM es obligatoria si hay un proveedor de email configurado");
  }
  if (infobipUrl !== undefined) {
    try {
      new URL(infobipUrl);
    } catch {
      problems.push("INFOBIP_BASE_URL: URL inválida");
    }
  }
  return {
    smsChain: chain(
      str("NOTIFY_SMS_PROVIDERS"),
      NOTIFY_PROVIDER_NAMES.sms,
      "NOTIFY_SMS_PROVIDERS",
      problems,
      true,
    ),
    emailChain: chain(
      str("NOTIFY_EMAIL_PROVIDERS"),
      NOTIFY_PROVIDER_NAMES.email,
      "NOTIFY_EMAIL_PROVIDERS",
      problems,
      false,
    ),
    smsDisabled: csv(str("NOTIFY_SMS_PROVIDERS") ?? "").includes(NOTIFY_CHANNEL_OFF),
    defaultPhonePrefix: str("NOTIFY_DEFAULT_PHONE_PREFIX"),
    defaultLocale: env.NOTIFY_DEFAULT_LOCALE as Locale,
    emailFrom: from,
    providerTimeoutMs: env.NOTIFY_PROVIDER_TIMEOUT_MS as number,
    breaker: {
      errorThresholdPercentage: env.NOTIFY_BREAKER_ERROR_PERCENT as number,
      volumeThreshold: env.NOTIFY_BREAKER_VOLUME as number,
      resetTimeoutMs: env.NOTIFY_BREAKER_RESET_MS as number,
    },
    providers: {
      ...(twilioSid !== undefined && twilioToken !== undefined && twilioFrom !== undefined
        ? { twilio: { accountSid: twilioSid, authToken: twilioToken, from: twilioFrom } }
        : {}),
      ...(infobipUrl !== undefined && infobipKey !== undefined
        ? { infobip: { baseUrl: infobipUrl, apiKey: infobipKey, from: str("INFOBIP_FROM") } }
        : {}),
      ...(snsRegion === undefined
        ? {}
        : { awsSns: { region: snsRegion, senderId: str("AWS_SNS_SENDER_ID") } }),
      ...(smtpHost === undefined
        ? {}
        : {
            smtp: {
              host: smtpHost,
              port: env.SMTP_PORT as number,
              secure: env.SMTP_SECURE as boolean,
              user: smtpUser,
              password: str("SMTP_PASSWORD"),
            },
          }),
      ...(sesRegion === undefined ? {} : { ses: { region: sesRegion } }),
      ...(sendgridKey === undefined ? {} : { sendgrid: { apiKey: sendgridKey } }),
    },
  };
}
