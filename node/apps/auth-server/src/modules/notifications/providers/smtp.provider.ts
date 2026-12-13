// Proveedor email SMTP. Patrón: adapter sobre nodemailer (carga perezosa; el transporte se crea
// una vez). Con TLS implícito (`SMTP_SECURE`) o STARTTLS según el puerto.
import type { Transporter } from "nodemailer";
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["smtp"]>;

export class SmtpEmailProvider implements NotificationProvider {
  readonly name = "smtp";
  private transport: Promise<Transporter> | undefined;

  constructor(
    private readonly settings: Settings,
    private readonly from: string,
  ) {}

  async send(message: OutboundMessage): Promise<void> {
    this.transport ??= this.create();
    const transport = await this.transport;
    await transport.sendMail({
      from: this.from,
      to: message.to,
      subject: message.subject,
      text: message.text,
      ...(message.html === undefined ? {} : { html: message.html }),
    });
  }

  private async create(): Promise<Transporter> {
    const { createTransport } = await import("nodemailer");
    const { host, port, secure, user, password } = this.settings;
    return createTransport({
      host,
      port,
      secure,
      ...(user === undefined || password === undefined ? {} : { auth: { user, pass: password } }),
    });
  }
}
