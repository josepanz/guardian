// Puerto de notificaciones. Patrón: port & adapter — el núcleo de usuarios y de MFA pide enviar una
// plantilla a un destinatario y no conoce el canal ni el proveedor. La implementación real es
// `NotificationService` (cadena de failover con circuit breaker por proveedor, plantillas i18n y
// ledger); el adaptador `console` queda como último recurso solo fuera de producción.
export type NotificationTemplate =
  | "email-verification"
  | "password-reset"
  | "account-exists"
  | "password-changed"
  | "otp"
  | "login-alert"
  | "factor-changed";

export interface Notification {
  readonly channel: "email" | "sms";
  /** Destinatario en claro: solo lo ve el proveedor; nunca se registra completo. */
  readonly to: string;
  readonly template: NotificationTemplate;
  readonly tenantSlug: string;
  /** Variables de la plantilla (p. ej. `link`, `code`). Pueden contener secretos de un solo uso. */
  readonly vars: Readonly<Record<string, string>>;
  readonly locale?: string;
}

export abstract class NotificationPort {
  /** Envío "mejor esfuerzo": nunca lanza (el resultado depende del flujo, no debe filtrar existencia). */
  abstract send(notification: Notification): Promise<void>;
  /** Como `send` pero informa si algún proveedor lo entregó (el OTP necesita saberlo). */
  abstract deliver(notification: Notification): Promise<boolean>;
  /**
   * ¿El canal está encendido? `false` solo si se apagó a propósito (`NOTIFY_SMS_PROVIDERS=none`):
   * los factores que dependen de él no se ofrecen ni se enrolan.
   */
  isChannelEnabled(channel: "email" | "sms"): boolean {
    return !this.disabledChannels().includes(channel);
  }
  /** Canales apagados a propósito; por defecto ninguno. */
  protected disabledChannels(): readonly ("email" | "sms")[] {
    return [];
  }
}
