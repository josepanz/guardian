// Registro de proveedores. Patrón: factory pura sobre la config — SOLO se construyen los
// proveedores con configuración completa (sin config, el proveedor no se registra). La cadena de
// cada canal sale de `NOTIFY_*_PROVIDERS` o, sin ella, de todos los configurados en un orden fijo.
// `console` solo existe fuera de producción: si la cadena queda vacía, en desarrollo entra
// `console`; en producción el arranque FALLA con un mensaje claro (fallo cerrado).
import type { AppConfig } from "../../core/config";
import type { ConsoleNotificationAdapter } from "./console-notification.adapter";
import type { NotificationProvider } from "./provider";
import { AwsSnsSmsProvider } from "./providers/aws-sns.provider";
import { InfobipSmsProvider } from "./providers/infobip.provider";
import { SendgridEmailProvider } from "./providers/sendgrid.provider";
import { SesEmailProvider } from "./providers/ses.provider";
import { SmtpEmailProvider } from "./providers/smtp.provider";
import { TwilioSmsProvider } from "./providers/twilio.provider";

export class NotificationConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NotificationConfigError";
  }
}

export interface ProviderChains {
  readonly sms: readonly NotificationProvider[];
  readonly email: readonly NotificationProvider[];
  /** Advertencias de arranque (proveedores en la cadena sin configuración, etc.). */
  readonly warnings: readonly string[];
}

const DEFAULT_ORDER = {
  sms: ["twilio", "infobip", "aws-sns"],
  email: ["smtp", "ses", "sendgrid"],
} as const;

export const missingProviderMessage = (channel: "sms" | "email"): string =>
  `Sin proveedor de ${channel} configurado: en producción se requiere al menos uno (${DEFAULT_ORDER[channel].join(", ")}) por entorno o en la base. El proveedor console no se permite.`;

export interface ChainOptions {
  /**
   * En producción, una cadena de entorno vacía no es un error acá: los proveedores de la base
   * pueden cubrirla. Quien lo pide verifica después que el canal tenga alguna fuente.
   */
  readonly allowEmptyInProduction?: boolean;
}

export function buildProviderChains(
  config: AppConfig,
  consoleProvider: ConsoleNotificationAdapter,
  options: ChainOptions = {},
): ProviderChains {
  const n = config.notifications;
  const p = n.providers;
  const from = n.emailFrom;
  const warnings: string[] = [];

  const configured: Record<string, NotificationProvider | undefined> = {
    twilio: p.twilio === undefined ? undefined : new TwilioSmsProvider(p.twilio),
    infobip: p.infobip === undefined ? undefined : new InfobipSmsProvider(p.infobip),
    "aws-sns": p.awsSns === undefined ? undefined : new AwsSnsSmsProvider(p.awsSns),
    smtp:
      p.smtp === undefined || from === undefined ? undefined : new SmtpEmailProvider(p.smtp, from),
    ses: p.ses === undefined || from === undefined ? undefined : new SesEmailProvider(p.ses, from),
    sendgrid:
      p.sendgrid === undefined || from === undefined
        ? undefined
        : new SendgridEmailProvider(p.sendgrid, from),
    console: config.isProduction ? undefined : consoleProvider,
  };

  const resolve = (
    channel: "sms" | "email",
    explicit: readonly string[] | undefined,
  ): readonly NotificationProvider[] => {
    const names = explicit ?? DEFAULT_ORDER[channel];
    const chain: NotificationProvider[] = [];
    for (const name of names) {
      const provider = configured[name];
      if (provider === undefined) {
        if (explicit !== undefined) {
          warnings.push(
            name === "console"
              ? `NOTIFY_${channel.toUpperCase()}_PROVIDERS: console no se registra en producción`
              : `NOTIFY_${channel.toUpperCase()}_PROVIDERS: ${name} sin configuración, no se registra`,
          );
        }
        continue;
      }
      chain.push(provider);
    }
    if (chain.length > 0) return chain;
    if (config.isProduction) {
      if (options.allowEmptyInProduction === true) return [];
      throw new NotificationConfigError(missingProviderMessage(channel));
    }
    warnings.push(`Sin proveedor de ${channel} configurado: se usa console (solo desarrollo)`);
    return [consoleProvider];
  };

  return {
    // `NOTIFY_SMS_PROVIDERS=none`: apagado a propósito, ni console en desarrollo ni error en producción.
    sms: n.smsDisabled ? [] : resolve("sms", n.smsChain),
    email: resolve("email", n.emailChain),
    warnings,
  };
}
