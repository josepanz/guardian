// Outbox de eventos de negocio (oleada 18c). Patrón: transactional outbox — `emit` escribe el
// evento (`webhook_event`) y una entrega pendiente por cada endpoint suscripto (`webhook_delivery`)
// con el MISMO cliente transaccional que el cambio de dominio: o se confirman las dos cosas o
// ninguna. Un worker aparte (`WebhookDispatcherService`) las entrega. Detalles:
//  - Fan-out al escribir: solo se suscriben los endpoints `active` y no borrados EN ESE MOMENTO; si
//    nadie está suscripto no se escribe nada (el outbox no crece sin destinatarios).
//  - `emitSafe` es para los puntos de dominio que NO usan transacción: escribe justo después del
//    cambio, best effort (un fallo se loguea y NO rompe la operación de negocio; el evento se pierde).
//  - El `data` lleva ids públicos y datos mínimos del catálogo: nunca hashes, secretos ni tokens.
import { Injectable, Logger } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { definitionOf, subscribes } from "./event-catalog";

/** Cliente transaccional o el servicio (los dos exponen los modelos del outbox). */
export type OutboxDb = Pick<
  Prisma.TransactionClient,
  "webhookEvent" | "webhookDelivery" | "webhookEndpoint"
>;

export interface EmitInput {
  readonly tenantId: string;
  readonly type: string;
  /** `publicId` del agregado (usuario) al que pertenece el evento. */
  readonly subject?: string | undefined;
  readonly data: Readonly<Record<string, unknown>>;
}

@Injectable()
export class WebhookEventsService {
  private readonly logger = new Logger(WebhookEventsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  /** Escribe el evento y sus entregas con `db`. Devuelve el id del evento o `null` si nadie escucha. */
  async emit(db: OutboxDb, input: EmitInput): Promise<string | null> {
    const def = definitionOf(input.type);
    if (def === undefined) throw new Error(`WEBHOOK_EVENT_UNKNOWN:${input.type}`);
    const endpoints = (
      await db.webhookEndpoint.findMany({
        where: { tenantId: input.tenantId, status: "active", deletedAt: null },
      })
    ).filter((e) => subscribes(e.events, input.type));
    if (endpoints.length === 0) return null;
    const now = this.clock.nowDate();
    const event = await db.webhookEvent.create({
      data: {
        tenantId: input.tenantId,
        type: input.type,
        version: def.version,
        subject: input.subject ?? null,
        payload: input.data as Prisma.InputJsonObject,
        occurredAt: now,
      },
    });
    await db.webhookDelivery.createMany({
      data: endpoints.map((e) => ({
        tenantId: input.tenantId,
        eventId: event.id,
        eventType: input.type,
        endpointId: e.id,
        nextAttemptAt: now,
      })),
    });
    return event.id;
  }

  /** Para puntos sin transacción: best effort, nunca lanza. */
  async emitSafe(input: EmitInput): Promise<void> {
    try {
      await this.emit(this.prisma, input);
    } catch {
      this.logger.error(`No se pudo escribir el evento ${input.type} en el outbox`);
    }
  }

  /** Crea una entrega NUEVA de un evento ya existente (reentrega o prueba): mismo `id` de evento. */
  async enqueueManual(
    db: OutboxDb,
    tenantId: string,
    eventId: string,
    eventType: string,
    endpointId: string,
  ): Promise<{ publicId: string }> {
    const row = await db.webhookDelivery.create({
      data: {
        tenantId,
        eventId,
        eventType,
        endpointId,
        manual: true,
        nextAttemptAt: this.clock.nowDate(),
      },
    });
    return { publicId: row.publicId };
  }
}
