// Adaptador `console`: proveedor de último recurso SOLO fuera de producción (el registro de
// proveedores no lo construye en producción). Guarda los últimos mensajes en memoria (los lee el test
// o un desarrollador con el `outbox`) y escribe en el log el destinatario enmascarado y el CONTENIDO
// del mensaje (código OTP, enlace de verificación o de reinicio) para que desarrollo y demo sean
// usables sin un servidor de correo. Si por error se construyera con la config de producción, solo
// registra plantilla y destinatario enmascarado: nunca los secretos. Sirve a los dos canales.
import { Inject, Injectable, Logger, Optional } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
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

  constructor(@Optional() @Inject(APP_CONFIG) private readonly config?: AppConfig) {}

  send(message: OutboundMessage): Promise<void> {
    const { notification } = message;
    this.messages.push(notification);
    if (this.messages.length > OUTBOX_LIMIT) this.messages.shift();
    const head = `template=${notification.template} channel=${notification.channel} to=${maskRecipient(notification.to)}`;
    if (this.config?.isProduction === true) {
      this.logger.log(head); // producción: jamás el contenido (lleva códigos y enlaces de un solo uso)
    } else {
      const subject = message.subject === "" ? "" : `\nsubject: ${message.subject}`;
      this.logger.log(`${head}${subject}\n${message.text}`);
    }
    return Promise.resolve();
  }

  get outbox(): readonly Notification[] {
    return this.messages;
  }
}
