// Historial de entregas de un webhook y acciones manuales (oleada 18c): listar con filtros, ver una
// (metadatos + payload del evento; nunca la firma ni las cabeceras), REENTREGAR (una entrega nueva
// del MISMO evento: mismo `id`, el receptor la deduplica) y enviar un evento de PRUEBA
// (`webhook.test`). Todo acotado por tenant y por endpoint (anti-BOLA: otro tenant es 404).
import { ConflictException, Injectable } from "@nestjs/common";
import type { WebhookDelivery, WebhookEvent } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { EVENT_CATALOG, TEST_EVENT_TYPE, WILDCARDS } from "../webhooks/event-catalog";
import { buildEnvelope, type EventEnvelope } from "../webhooks/webhook-envelope";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { auditAdmin, decodeCursor, notFound, pageLimit, type Page } from "./admin-support";

export const DELIVERY_STATUSES = ["pending", "delivered", "failed", "discarded"] as const;

export interface DeliveryView {
  readonly id: string;
  readonly eventId: string;
  readonly type: string;
  /** `pending` | `delivered` | `failed` (dead-letter) | `discarded`. */
  readonly status: string;
  readonly attempts: number;
  readonly nextAttemptAt: string | null;
  readonly lastAttemptAt: string | null;
  readonly deliveredAt: string | null;
  readonly lastStatus: number | null;
  /** Código estable del último fallo (`HTTP_503`, `TIMEOUT`, `RETRIES_EXHAUSTED`...). */
  readonly lastError: string | null;
  /** Creada por reentrega o prueba desde el panel. */
  readonly manual: boolean;
  readonly createdAt: string;
}

export interface DeliveryDetail extends DeliveryView {
  /** Lo que recibe el endpoint (sin firma ni cabeceras). */
  readonly payload: EventEnvelope | null;
}

export interface DeliveryFilters {
  readonly status?: string | undefined;
  readonly type?: string | undefined;
  readonly from?: string | undefined;
  readonly to?: string | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface CatalogView {
  readonly version: number;
  readonly events: readonly {
    readonly type: string;
    readonly version: number;
    readonly fields: readonly string[];
    readonly pii: readonly string[];
  }[];
  readonly wildcards: readonly string[];
}

const view = (d: WebhookDelivery): DeliveryView => ({
  id: d.publicId,
  eventId: d.eventId,
  type: d.eventType,
  status: d.status,
  attempts: d.attempts,
  nextAttemptAt: d.status === "pending" ? d.nextAttemptAt.toISOString() : null,
  lastAttemptAt: d.lastAttemptAt?.toISOString() ?? null,
  deliveredAt: d.deliveredAt?.toISOString() ?? null,
  lastStatus: d.lastStatus,
  lastError: d.lastError,
  manual: d.manual,
  createdAt: d.createdAt.toISOString(),
});

@Injectable()
export class AdminWebhookDeliveriesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly events: WebhookEventsService,
  ) {}

  catalog(): CatalogView {
    return {
      version: 1,
      events: EVENT_CATALOG.map((e) => ({
        type: e.type,
        version: e.version,
        fields: e.fields,
        pii: e.pii,
      })),
      wildcards: WILDCARDS,
    };
  }

  private async endpoint(tenantId: string, publicId: string) {
    const row = await this.prisma.webhookEndpoint.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, deletedAt: null },
    });
    return row ?? notFound();
  }

  async list(
    tenantId: string,
    webhookPublicId: string,
    f: DeliveryFilters,
  ): Promise<Page<DeliveryView>> {
    const endpoint = await this.endpoint(tenantId, webhookPublicId);
    const limit = pageLimit(f.limit);
    const after = decodeCursor(f.cursor);
    const from = f.from === undefined ? undefined : new Date(f.from);
    const to = f.to === undefined ? undefined : new Date(f.to);
    const rows = await this.prisma.webhookDelivery.findMany({
      where: {
        tenantId,
        endpointId: endpoint.id,
        ...(f.status === undefined ? {} : { status: f.status }),
        ...(f.type === undefined ? {} : { eventType: f.type }),
        ...(from === undefined && to === undefined
          ? {}
          : {
              createdAt: {
                ...(from === undefined ? {} : { gte: from }),
                ...(to === undefined ? {} : { lte: to }),
              },
            }),
        // Más nuevas primero: el id es UUID v7 (ordena por tiempo).
        ...(after === undefined ? {} : { id: { lt: after } }),
      },
      orderBy: { id: "desc" },
      take: limit + 1,
    });
    const items = rows.slice(0, limit);
    const last = rows.length > limit ? items.at(-1) : undefined;
    return {
      items: items.map(view),
      nextCursor: last === undefined ? null : Buffer.from(last.id, "utf8").toString("base64url"),
    };
  }

  private async deliveryOf(
    tenantId: string,
    endpointId: string,
    publicId: string,
  ): Promise<WebhookDelivery> {
    const row = await this.prisma.webhookDelivery.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, endpointId },
    });
    return row ?? notFound();
  }

  async get(
    tenantId: string,
    tenantPublicId: string,
    webhookPublicId: string,
    deliveryPublicId: string,
  ): Promise<DeliveryDetail> {
    const endpoint = await this.endpoint(tenantId, webhookPublicId);
    const row = await this.deliveryOf(tenantId, endpoint.id, deliveryPublicId);
    const event: WebhookEvent | null = await this.prisma.webhookEvent.findFirst({
      where: { id: row.eventId, tenantId },
    });
    return {
      ...view(row),
      payload: event === null ? null : buildEnvelope(event, tenantPublicId),
    };
  }

  /** Reentrega: una entrega NUEVA del mismo evento (mismo `id`) al mismo endpoint. 409 si no está activo. */
  async redeliver(
    admin: AdminPrincipal,
    webhookPublicId: string,
    deliveryPublicId: string,
  ): Promise<DeliveryView> {
    const endpoint = await this.endpoint(admin.tenantId, webhookPublicId);
    const source = await this.deliveryOf(admin.tenantId, endpoint.id, deliveryPublicId);
    if (endpoint.status !== "active") throw new ConflictException();
    const created = await this.events.enqueueManual(
      this.prisma,
      admin.tenantId,
      source.eventId,
      source.eventType,
      endpoint.id,
    );
    await auditAdmin(this.audit, admin, "webhooks", "redeliver", endpoint.publicId);
    return view(await this.deliveryOf(admin.tenantId, endpoint.id, created.publicId));
  }

  /** Evento de prueba (`webhook.test`) solo a este endpoint, sin importar su suscripción. 409 si no está activo. */
  async sendTest(admin: AdminPrincipal, webhookPublicId: string): Promise<DeliveryView> {
    const endpoint = await this.endpoint(admin.tenantId, webhookPublicId);
    if (endpoint.status !== "active") throw new ConflictException();
    const event = await this.prisma.webhookEvent.create({
      data: {
        tenantId: admin.tenantId,
        type: TEST_EVENT_TYPE,
        version: 1,
        subject: null,
        payload: { message: "guardian webhook test" },
        occurredAt: this.clock.nowDate(),
      },
    });
    const created = await this.events.enqueueManual(
      this.prisma,
      admin.tenantId,
      event.id,
      TEST_EVENT_TYPE,
      endpoint.id,
    );
    await auditAdmin(this.audit, admin, "webhooks", "test", endpoint.publicId);
    return view(await this.deliveryOf(admin.tenantId, endpoint.id, created.publicId));
  }
}
