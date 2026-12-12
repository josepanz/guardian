// Proveedor SMS Amazon SNS. Patrón: adapter sobre el SDK v3 (carga perezosa). Las credenciales las
// resuelve la cadena por defecto del SDK (rol, perfil); acá solo se configura la región.
import type { SNSClient } from "@aws-sdk/client-sns";
import type { NotificationsConfig } from "../../../core/config";
import type { NotificationProvider, OutboundMessage } from "../provider";

type Settings = NonNullable<NotificationsConfig["providers"]["awsSns"]>;

export class AwsSnsSmsProvider implements NotificationProvider {
  readonly name = "aws-sns";
  private client: Promise<SNSClient> | undefined;

  constructor(private readonly settings: Settings) {}

  async send(message: OutboundMessage): Promise<void> {
    const sns = await import("@aws-sdk/client-sns");
    this.client ??= Promise.resolve(new sns.SNSClient({ region: this.settings.region }));
    const client = await this.client;
    await client.send(
      new sns.PublishCommand({
        PhoneNumber: message.to,
        Message: message.text,
        ...(this.settings.senderId === undefined
          ? {}
          : {
              MessageAttributes: {
                "AWS.SNS.SMS.SenderID": { DataType: "String", StringValue: this.settings.senderId },
              },
            }),
      }),
    );
  }
}
