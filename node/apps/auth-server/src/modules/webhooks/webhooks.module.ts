// Despachador de eventos de negocio: necesita la firma GRS-1 y la salida HTTP controlada.
import { Module } from "@nestjs/common";
import { ApiClientsModule } from "../api-clients/api-clients.module";
import { WebhookDispatchScheduler } from "./webhook-dispatch.scheduler";
import { WebhookDispatcherService } from "./webhook-dispatcher.service";
import { WebhookMetricsService } from "./webhook-metrics.service";

@Module({
  imports: [ApiClientsModule],
  providers: [WebhookDispatcherService, WebhookDispatchScheduler, WebhookMetricsService],
  exports: [WebhookDispatcherService, WebhookDispatchScheduler],
})
export class WebhooksModule {}
