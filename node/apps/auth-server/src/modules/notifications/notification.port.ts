// Puerto de notificaciones. Patrón: port & adapter — el núcleo de usuarios pide enviar una
// plantilla a un destinatario y no conoce el canal. Hoy solo existe el adaptador `console`
// (memoria acotada + log sin PII). Los proveedores reales (SMTP, SES, SendGrid, Twilio...) con
// failover y circuit breaker llegan en la oleada 8 implementando este mismo puerto.
export type NotificationTemplate =
  "email-verification" | "password-reset" | "account-exists" | "password-changed";

export interface Notification {
  readonly channel: "email" | "sms";
  /** Destinatario en claro: solo lo ve el adaptador; nunca se registra completo. */
  readonly to: string;
  readonly template: NotificationTemplate;
  readonly tenantSlug: string;
  /** Variables de la plantilla (p. ej. `link`). Pueden contener secretos de un solo uso. */
  readonly vars: Readonly<Record<string, string>>;
  readonly locale?: string;
}

export abstract class NotificationPort {
  abstract send(notification: Notification): Promise<void>;
}
