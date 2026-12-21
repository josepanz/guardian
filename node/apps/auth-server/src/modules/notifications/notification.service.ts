// Servicio de notificaciones. Patrón: facade sobre strategy + chain — implementa `NotificationPort`:
// normaliza el destinatario (teléfono E.164 con el prefijo por defecto de la config), renderiza la
// plantilla i18n, envía por la cadena de failover del canal y deja un asiento por intento en el
// ledger (`NotificationLog`) con el destinatario SIEMPRE enmascarado. Ni el log ni el ledger
// contienen el texto, los códigos ni el destinatario completo. `send` nunca lanza (no filtra
// existencia de cuentas); `deliver` informa si alguien entregó.
import {
  Inject,
  Injectable,
  Logger,
  type OnApplicationBootstrap,
  type OnModuleDestroy,
} from "@nestjs/common";
import type { Tenant } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { currentTraceId } from "../../common/http/request-context";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { FailoverSender, type Attempt } from "./failover-sender";
import { NotificationPort, type Notification } from "./notification.port";
import { DbProviderChains } from "./db-provider-chains.service";
import {
  NotificationConfigError,
  buildProviderChains,
  missingProviderMessage,
} from "./provider-registry";
import { maskRecipient, normalizePhone } from "./recipient";
import {
  projectBrandingDoc,
  projectNotificationTexts,
  resolveScreen,
} from "../tenants/branding-schema";
import { renderEmailHtml } from "./email-html";
import { settingsSection } from "../tenants/tenant-settings";
import { applyTenantTexts, renderTemplate, resolveLocale } from "./templates";

@Injectable()
export class NotificationService
  extends NotificationPort
  implements OnModuleDestroy, OnApplicationBootstrap
{
  private readonly logger = new Logger(NotificationService.name);
  /** Cadenas de entorno: valen si la base no define proveedores activos del canal. */
  private readonly senders: Readonly<Partial<Record<"sms" | "email", FailoverSender>>>;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    consoleProvider: ConsoleNotificationAdapter,
    private readonly dbChains: DbProviderChains,
  ) {
    super();
    const chains = buildProviderChains(config, consoleProvider, { allowEmptyInProduction: true });
    const n = config.notifications;
    const options = {
      timeoutMs: n.providerTimeoutMs,
      errorThresholdPercentage: n.breaker.errorThresholdPercentage,
      volumeThreshold: n.breaker.volumeThreshold,
      resetTimeoutMs: n.breaker.resetTimeoutMs,
    };
    this.senders = {
      ...(chains.sms.length === 0 ? {} : { sms: new FailoverSender(chains.sms, options) }),
      ...(chains.email.length === 0 ? {} : { email: new FailoverSender(chains.email, options) }),
    };
    for (const w of chains.warnings) this.logger.warn(w);
    if (config.notifications.smsDisabled) {
      this.logger.log("canal sms apagado (NOTIFY_SMS_PROVIDERS=none)");
    }
    this.logger.log(
      `entorno: sms=[${this.senders.sms?.providerNames.join(",") ?? ""}] email=[${this.senders.email?.providerNames.join(",") ?? ""}]`,
    );
  }

  /** Fallo cerrado en producción: cada canal necesita proveedores de entorno o de la base. */
  async onApplicationBootstrap(): Promise<void> {
    if (this.config.notifications.smsDisabled && (await this.dbChains.senderFor("sms"))) {
      this.logger.warn(
        "NOTIFY_SMS_PROVIDERS=none: hay proveedores sms activos en la base y se IGNORAN (el canal sigue apagado)",
      );
    }
    if (!this.config.isProduction) return;
    for (const channel of ["sms", "email"] as const) {
      if (channel === "sms" && this.config.notifications.smsDisabled) continue;
      if (
        this.senders[channel] === undefined &&
        (await this.dbChains.senderFor(channel)) === undefined
      ) {
        throw new NotificationConfigError(missingProviderMessage(channel));
      }
    }
  }

  onModuleDestroy(): void {
    this.senders.sms?.shutdown();
    this.senders.email?.shutdown();
  }

  protected override disabledChannels(): readonly ("email" | "sms")[] {
    return this.config.notifications.smsDisabled ? ["sms"] : [];
  }

  /** Cadena efectiva: la de la base si hay proveedores activos utilizables; si no, la de entorno. */
  private async senderFor(channel: "sms" | "email"): Promise<{
    readonly sender: FailoverSender | undefined;
    readonly source: "database" | "environment";
  }> {
    // Apagado a propósito: la base no lo reactiva.
    if (!this.isChannelEnabled(channel)) return { sender: undefined, source: "environment" };
    const db = await this.dbChains.senderFor(channel);
    return db === undefined
      ? { sender: this.senders[channel], source: "environment" }
      : { sender: db, source: "database" };
  }

  /** Cambio de proveedores en base: la próxima entrega relee la cadena. */
  invalidateProviders(channel: "sms" | "email"): Promise<void> {
    return this.dbChains.invalidate(channel);
  }

  /** Cadena de proveedores por canal con el estado de cada circuito (sin credenciales). */
  async providerStatus(): Promise<
    readonly {
      readonly channel: "sms" | "email";
      readonly source: "database" | "environment";
      readonly providers: readonly { readonly name: string; readonly state: string }[];
    }[]
  > {
    const out = [];
    for (const channel of ["sms", "email"] as const) {
      const { sender, source } = await this.senderFor(channel);
      out.push({
        channel,
        source,
        providers: (sender?.providerNames ?? []).map((name) => ({
          name,
          state: sender?.stateOf(name) ?? "unknown",
        })),
      });
    }
    return out;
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
    const tenant = await this.findTenant(notification.tenantSlug);
    if (to === undefined) {
      await this.ledger(notification, tenant, locale, masked, [
        { provider: "none", ok: false, errorCode: "PROVIDER_ERROR" },
      ]);
      this.logger.warn(`template=${notification.template} to=${masked} destino inválido`);
      return false;
    }
    const base = renderTemplate(notification.template, locale, notification.vars);
    const branding = settingsSection(tenant?.settings, "branding");
    const tenantTexts = projectNotificationTexts(branding, locale);
    const { subject, text } = applyTenantTexts(base, notification.channel, tenantTexts);
    const html =
      notification.channel === "email"
        ? renderEmailHtml({
            subject,
            body: base.text,
            header: tenantTexts?.emailHeader,
            footer: tenantTexts?.emailFooter,
            tokens: resolveScreen(projectBrandingDoc(branding, { fontOrigins: [] }), "email"),
          })
        : undefined;
    const { sender } = await this.senderFor(notification.channel);
    if (sender === undefined) {
      // Producción sin proveedores (la base los desactivó después del arranque): fallo cerrado.
      await this.ledger(notification, tenant, locale, masked, [
        { provider: "none", ok: false, errorCode: "PROVIDER_ERROR" },
      ]);
      this.logger.error(`channel=${notification.channel} to=${masked} sin proveedores`);
      return false;
    }
    const result = await sender.send({
      channel: notification.channel,
      to,
      subject,
      text,
      ...(html === undefined ? {} : { html }),
      notification,
    });
    await this.ledger(notification, tenant, locale, masked, result.attempts);
    if (result.deliveredBy === undefined) {
      this.logger.error(
        `template=${notification.template} channel=${notification.channel} to=${masked} sin proveedor disponible`,
      );
      return false;
    }
    return true;
  }

  /** Un asiento por intento; el ledger nunca rompe el envío. */
  private async findTenant(slug: string): Promise<Tenant | null> {
    try {
      return await this.prisma.tenant.findFirst({ where: { slug } });
    } catch {
      return null; // los textos del tenant son opcionales: sin ellos se usa la plantilla base
    }
  }

  private async ledger(
    n: Notification,
    tenant: Tenant | null,
    locale: string,
    masked: string,
    attempts: readonly Attempt[],
  ): Promise<void> {
    try {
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
