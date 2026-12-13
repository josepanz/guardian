// Contrato de un proveedor de salida. Patrón: strategy — cada proveedor (SMS o email) implementa
// `NotificationProvider`; la cadena de failover solo conoce esta interfaz. Un proveedor sin
// configuración no se construye (ver `provider-registry.ts`).
import type { Notification } from "./notification.port";

export interface OutboundMessage {
  readonly channel: "email" | "sms";
  /** Destinatario ya normalizado (E.164 para SMS). */
  readonly to: string;
  /** Solo email. */
  readonly subject: string;
  readonly text: string;
  /** Solo email: alternativa HTML con la plantilla del tenant (`screens.email`). */
  readonly html?: string | undefined;
  /** La notificación original (el adaptador `console` la guarda para los tests). */
  readonly notification: Notification;
}

export interface NotificationProvider {
  readonly name: string;
  send(message: OutboundMessage): Promise<void>;
}
