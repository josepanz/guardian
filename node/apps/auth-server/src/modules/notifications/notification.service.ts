// Servicio de notificaciones. Patrón: facade sobre strategy + chain — implementa `NotificationPort`:
// normaliza el destinatario (teléfono E.164 con el prefijo por defecto de la config), renderiza la
// plantilla i18n, envía por la cadena de failover del canal y deja un asiento por intento en el
// ledger (`NotificationLog`) con el destinatario SIEMPRE enmascarado. Ni el log ni el ledger
// contienen el texto, los códigos ni el destinatario completo. `send` nunca lanza (no filtra
// existencia de cuentas); `deliver` informa si alguien entregó.
import { Inject, Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { currentTraceId } from "../../common/http/request-context";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { FailoverSender, type Attempt } from "./failover-sender";
import { NotificationPort, type Notification } from "./notification.port";
import { buildProviderChains } from "./provider-registry";
import { maskRecipient, normalizePhone } from "./recipient";
import { renderTemplate, resolveLocale } from "./templates";

@Injectable()
export class NotificationService extends NotificationPort implements OnModuleDestroy {
  private readonly logger = new Logger(NotificationService.name);
  private readonly senders: Readonly<Record<"sms" | "email", FailoverSender>>;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    consoleProvider: ConsoleNotificationAdapter,
  ) {
    super();
    const chains = buildProviderChains(config, consoleProvider);
    const n = config.notifications;
    const options = {
      timeoutMs: n.providerTimeoutMs,
      errorThresholdPercentage: n.breaker.errorThresholdPercentage,
      volumeThreshold: n.breaker.volumeThreshold,
      resetTimeoutMs: n.breaker.resetTimeoutMs,
    };
    this.senders = {
      sms: new FailoverSender(chains.sms, options),
      email: new FailoverSender(chains.email, options),
    };
    for (const w of chains.warnings) this.logger.warn(w);
    this.logger.log(
      `sms=[${this.senders.sms.providerNames.join(",")}] email=[${this.senders.email.providerNames.join(",")}]`,
    );
  }

  onModuleDestroy(): void {
    this.senders.sms.shutdown();
    this.senders.email.shutdown();
  }

  /** Cadena de proveedores por canal con el estado de cada circuito (sin credenciales). */
  providerStatus(): readonly {
    readonly channel: "sms" | "email";
    readonly providers: readonly { readonly name: string; readonly state: string }[];
  }[] {
    return (["sms", "email"] as const).map((channel) => ({
      channel,
      providers: this.senders[channel].providerNames.map((name) => ({
        name,
        state: this.senders[channel].stateOf(name),
      })),
    }));
  }

  async send(notification: Notification): Promise<void> {
    await this.deliver(notification);
  }

  async deliver(notification: Notification): Promise<boolean> {
    const masked = maskRecipient(notification.to);
    const to =
      notification.channel === "sms"
        ? normalizePhone(notification.to, this.config.notifications.defaultPhonePrefix)
        : notification.to;
    const locale = resolveLocale(notification.locale, this.config.notifications.defaultLocale);
    if (to === undefined) {
      await this.ledger(notification, locale, masked, [
        { provider: "none", ok: false, errorCode: "PROVIDER_ERROR" },
      ]);
      this.logger.warn(`template=${notification.template} to=${masked} destino inválido`);
      return false;
    }
    const { subject, text } = renderTemplate(notification.template, locale, notification.vars);
    const result = await this.senders[notification.channel].send({
      channel: notification.channel,
      to,
      subject,
      text,
      notification,
    });
    await this.ledger(notification, locale, masked, result.attempts);
    if (result.deliveredBy === undefined) {
      this.logger.error(
        `template=${notification.template} channel=${notification.channel} to=${masked} sin proveedor disponible`,
      );
      return false;
    }
    return true;
  }

  /** Un asiento por intento; el ledger nunca rompe el envío. */
  private async ledger(
    n: Notification,
    locale: string,
    masked: string,
    attempts: readonly Attempt[],
  ): Promise<void> {
    try {
      const tenant = await this.prisma.tenant.findFirst({ where: { slug: n.tenantSlug } });
      if (tenant === null) return;
      const traceId = currentTraceId();
      let attempt = 0;
      for (const a of attempts) {
        attempt += 1;
        await this.prisma.notificationLog.create({
          data: {
            tenantId: tenant.id,
            channel: n.channel,
            provider: a.provider,
            recipientMasked: masked,
            template: n.template,
            locale,
            status: a.ok ? "sent" : "failed",
            attempt,
            ...(a.errorCode === undefined ? {} : { errorCode: a.errorCode }),
            ...(traceId === undefined ? {} : { traceId }),
          },
        });
      }
    } catch {
      this.logger.warn("no se pudo escribir el ledger de notificaciones");
    }
  }
}
