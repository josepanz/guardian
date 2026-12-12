// Adaptador `console`: proveedor de último recurso SOLO fuera de producción. Guarda los últimos
// mensajes en memoria (los lee el test o un desarrollador con el `outbox`) y registra solo
// plantilla y destinatario enmascarado. Nunca escribe en el log las variables (llevan tokens y
// códigos de un solo uso). Sirve a los dos canales.
import { Injectable, Logger } from "@nestjs/common";
import type { Notification } from "./notification.port";
import type { NotificationProvider, OutboundMessage } from "./provider";
import { maskRecipient } from "./recipient";

export { maskRecipient } from "./recipient";

const OUTBOX_LIMIT = 200;

@Injectable()
export class ConsoleNotificationAdapter implements NotificationProvider {
  readonly name = "console";
  private readonly logger = new Logger(ConsoleNotificationAdapter.name);
  private readonly messages: Notification[] = [];

  send(message: OutboundMessage): Promise<void> {
    const { notification } = message;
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
