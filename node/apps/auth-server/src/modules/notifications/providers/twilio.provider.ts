// Proveedor SMS Twilio. Patrón: adapter sobre el SDK oficial, cargado perezosamente (solo si el
// proveedor está configurado) y creado una sola vez. El texto del error del SDK no sale de acá.
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["twilio"]>;

export class TwilioSmsProvider implements NotificationProvider {
  readonly name = "twilio";
  private client: Promise<Awaited<ReturnType<typeof createClient>>> | undefined;

  constructor(private readonly settings: Settings) {}

  async send(message: OutboundMessage): Promise<void> {
    this.client ??= createClient(this.settings);
    const client = await this.client;
    await client.messages.create({
      to: message.to,
      from: this.settings.from,
      body: message.text,
    });
  }
}

async function createClient(settings: Settings) {
  const { default: twilio } = await import("twilio");
  return twilio(settings.accountSid, settings.authToken);
}
