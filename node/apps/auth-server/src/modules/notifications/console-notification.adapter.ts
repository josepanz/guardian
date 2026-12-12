// Adaptador `console` del `NotificationPort`: guarda los últimos mensajes en memoria (los lee el
// test o un desarrollador con el `outbox`) y registra solo plantilla y destinatario enmascarado.
// Nunca escribe en el log las variables (llevan tokens de un solo uso).
import { Injectable, Logger } from "@nestjs/common";
import { NotificationPort, type Notification } from "./notification.port";

const OUTBOX_LIMIT = 200;

/** `ana@example.com` -> `a***@example.com`; cualquier otro valor se enmascara entero salvo 2 últimos. */
export function maskRecipient(to: string): string {
  const at = to.indexOf("@");
  if (at > 0) return `${to.slice(0, 1)}***${to.slice(at)}`;
  return `${"*".repeat(Math.max(to.length - 2, 1))}${to.slice(-2)}`;
}

@Injectable()
export class ConsoleNotificationAdapter extends NotificationPort {
  private readonly logger = new Logger(ConsoleNotificationAdapter.name);
  private readonly messages: Notification[] = [];

  send(notification: Notification): Promise<void> {
    this.messages.push(notification);
    if (this.messages.length > OUTBOX_LIMIT) this.messages.shift();
    this.logger.log(
      `template=${notification.template} channel=${notification.channel} to=${maskRecipient(notification.to)}`,
    );
    return Promise.resolve();
  }

  get outbox(): readonly Notification[] {
    return this.messages;
  }
}
