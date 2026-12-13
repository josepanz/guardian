import { Global, Module } from "@nestjs/common";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { DbProviderChains } from "./db-provider-chains.service";
import { NotificationPort } from "./notification.port";
import { NotificationService } from "./notification.service";
import { ProviderSecretService } from "./provider-secret.service";

@Global()
@Module({
  providers: [
    ConsoleNotificationAdapter,
    ProviderSecretService,
    DbProviderChains,
    NotificationService,
    { provide: NotificationPort, useExisting: NotificationService },
  ],
  exports: [
    NotificationPort,
    NotificationService,
    ConsoleNotificationAdapter,
    ProviderSecretService,
    DbProviderChains,
  ],
})
export class NotificationsModule {}
