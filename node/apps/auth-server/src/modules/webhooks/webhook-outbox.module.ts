// Outbox de eventos de negocio: global para que cualquier módulo de dominio emita sin importar
// al despachador (que sí depende de la firma y de la salida HTTP).
import { Global, Module } from "@nestjs/common";
import { WebhookEventsService } from "./webhook-events.service";

@Global()
@Module({ providers: [WebhookEventsService], exports: [WebhookEventsService] })
export class WebhookOutboxModule {}
