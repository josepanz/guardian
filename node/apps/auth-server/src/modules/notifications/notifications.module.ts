import { Global, Module } from "@nestjs/common";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { NotificationPort } from "./notification.port";
import { NotificationService } from "./notification.service";

@Global()
@Module({
  providers: [
    ConsoleNotificationAdapter,
    NotificationService,
    { provide: NotificationPort, useExisting: NotificationService },
  ],
  exports: [NotificationPort, NotificationService, ConsoleNotificationAdapter],
})
export class NotificationsModule {}
