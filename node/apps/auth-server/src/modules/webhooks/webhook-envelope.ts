// Contrato del cuerpo y de las cabeceras de un evento entregado (oleada 18c). El `id` es el del
// evento y NO cambia entre intentos ni reentregas: el receptor deduplica por él.
import type { WebhookEvent } from "@prisma/client";

export interface EventEnvelope {
  /** UUID del evento: estable entre reintentos y reentregas. */
  readonly id: string;
  readonly type: string;
  /** Versión del esquema de `data` de este tipo. */
  readonly version: number;
  /** ISO 8601 UTC del momento en que ocurrió el cambio. */
  readonly occurredAt: string;
  /** Posición monótona de inserción (orden de emisión; puede tener huecos). */
  readonly sequence: number;
  /** `publicId` del tenant. */
  readonly tenant: string;
  readonly data: unknown;
}

export function buildEnvelope(event: WebhookEvent, tenantPublicId: string): EventEnvelope {
  return {
    id: event.id,
    type: event.type,
    version: event.version,
    occurredAt: event.occurredAt.toISOString(),
    sequence: Number(event.seq),
    tenant: tenantPublicId,
    data: event.payload,
  };
}

/** Cabeceras propias (en minúscula: entran en la firma GRS-1). */
export function eventHeaders(
  envelope: EventEnvelope,
  attempt: number,
): Readonly<Record<string, string>> {
  return {
    "guardian-event-id": envelope.id,
    "guardian-event-type": envelope.type,
    "guardian-delivery-attempt": String(attempt),
  };
}
