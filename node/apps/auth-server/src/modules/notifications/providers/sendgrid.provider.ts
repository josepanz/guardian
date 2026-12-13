// Proveedor email SendGrid. Patrón: adapter sobre el SDK oficial (carga perezosa; la clave se
// fija una sola vez al crear el cliente).
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["sendgrid"]>;

async function loadMail(apiKey: string) {
  const { default: mail } = await import("@sendgrid/mail");
  mail.setApiKey(apiKey);
  return mail;
}

export class SendgridEmailProvider implements NotificationProvider {
  readonly name = "sendgrid";
  private mail: Promise<Awaited<ReturnType<typeof loadMail>>> | undefined;

  constructor(
    private readonly settings: Settings,
    private readonly from: string,
  ) {}

  async send(message: OutboundMessage): Promise<void> {
    this.mail ??= loadMail(this.settings.apiKey);
    const mail = await this.mail;
    await mail.send({
      to: message.to,
      from: this.from,
      subject: message.subject,
      text: message.text,
      ...(message.html === undefined ? {} : { html: message.html }),
    });
  }
}
