// Proveedor email Amazon SES (API v2). Patrón: adapter sobre el SDK v3 (carga perezosa); las
// credenciales salen de la cadena por defecto del SDK.
import type { SESv2Client } from "@aws-sdk/client-sesv2";
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["ses"]>;

export class SesEmailProvider implements NotificationProvider {
  readonly name = "ses";
  private client: SESv2Client | undefined;

  constructor(
    private readonly settings: Settings,
    private readonly from: string,
  ) {}

  async send(message: OutboundMessage): Promise<void> {
    const ses = await import("@aws-sdk/client-sesv2");
    this.client ??= new ses.SESv2Client({ region: this.settings.region });
    await this.client.send(
      new ses.SendEmailCommand({
        FromEmailAddress: this.from,
        Destination: { ToAddresses: [message.to] },
        Content: {
          Simple: {
            Subject: { Data: message.subject, Charset: "UTF-8" },
            Body: {
              Text: { Data: message.text, Charset: "UTF-8" },
              ...(message.html === undefined
                ? {}
                : { Html: { Data: message.html, Charset: "UTF-8" } }),
            },
          },
        },
      }),
    );
  }
}
