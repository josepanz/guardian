// Proveedor SMS Infobip. Patrón: adapter sobre el SDK oficial (carga perezosa). El SDK devuelve
// el error como valor en vez de lanzarlo: acá se convierte en excepción para que el failover y el
// breaker lo vean como fallo.
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["infobip"]>;

interface SmsApi {
  send(request: unknown): Promise<unknown>;
}

function smsApi(client: unknown): SmsApi {
  const channels: unknown =
    typeof client === "object" && client !== null && "channels" in client ? client.channels : null;
  const sms: unknown =
    typeof channels === "object" && channels !== null && "sms" in channels ? channels.sms : null;
  if (typeof sms === "object" && sms !== null && "send" in sms && typeof sms.send === "function") {
    return sms as SmsApi; // forma verificada arriba: el SDK publica `channels` como `any`
  }
  throw new Error("INFOBIP_SDK_SHAPE");
}

export class InfobipSmsProvider implements NotificationProvider {
  readonly name = "infobip";
  private api: Promise<SmsApi> | undefined;

  constructor(private readonly settings: Settings) {}

  async send(message: OutboundMessage): Promise<void> {
    this.api ??= this.create();
    const api = await this.api;
    const result = await api.send({
      type: "text",
      messages: [
        {
          destinations: [{ to: message.to }],
          ...(this.settings.from === undefined ? {} : { from: this.settings.from }),
          text: message.text,
        },
      ],
    });
    if (result instanceof Error) throw result;
  }

  private async create(): Promise<SmsApi> {
    const { Infobip, AuthType } = await import("@infobip-api/sdk");
    // `Reflect.construct`: el SDK tipa su configuración con una clase, no con una interfaz.
    const auth: Record<string, unknown> = {
      baseUrl: this.settings.baseUrl,
      apiKey: this.settings.apiKey,
      authType: AuthType.ApiKey,
    };
    const client: unknown = Reflect.construct(Infobip, [auth]);
    return smsApi(client);
  }
}
