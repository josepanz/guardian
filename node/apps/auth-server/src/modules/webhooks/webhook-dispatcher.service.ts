// Despachador del outbox (oleada 18c). Patrón: worker de polling con lease optimista.
//  - Un INTENTO por entrega y por ciclo; el backoff se persiste en `next_attempt_at` (no se duerme
//    en el worker, así un receptor lento no frena a los demás).
//  - Entre réplicas: cada entrega se "reclama" con un `updateMany` condicional (compare-and-set
//    sobre `status`, `attempts`, `next_attempt_at` y `locked_until`): solo una réplica gana el
//    `count === 1` y entrega. Se eligió esto y no `FOR UPDATE SKIP LOCKED` porque el repo no usa SQL
//    crudo para colas y el CAS es portable (también corre sobre el FakePrisma de los e2e). El lease
//    (`LEASE_MS`) cubre un worker caído: vencido, otra réplica retoma (entrega al-menos-una-vez; el
//    receptor deduplica por `id`).
//  - Resultado: 2xx/3xx `delivered`; transitorio (red, timeout, 408/425/429/5xx) reprograma con
//    backoff + jitter y respeta `Retry-After`; permanente (4xx, host no permitido) `failed`;
//    superados `maxRetries` reintentos `failed` (dead-letter, visible y reentregable en el panel).
//  - Endpoint borrado o evento fuera de catálogo: `discarded`. Endpoint pausado o inhabilitado: la
//    entrega queda `pending` y se revisa cada `INACTIVE_RECHECK_MS` sin gastar intentos.
import { Inject, Injectable, Logger } from "@nestjs/common";
import type { WebhookDelivery, WebhookEndpoint } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  backoffDelayMs,
  webhookSigningId,
  WebhookSignerService,
} from "../api-clients/webhook-signer.service";
import { OutboundError } from "../outbound/outbound.service";
import { definitionOf } from "./event-catalog";
import { buildEnvelope, eventHeaders } from "./webhook-envelope";
import { WebhookMetricsService } from "./webhook-metrics.service";

export const LEASE_MS = 60_000;
export const INACTIVE_RECHECK_MS = 60_000;
const RETRYABLE_ERRORS = new Set(["NETWORK", "TIMEOUT"]);
const isRetryableStatus = (s: number): boolean => s === 408 || s === 425 || s === 429 || s >= 500;

export interface DispatchSummary {
  readonly claimed: number;
  readonly delivered: number;
  readonly retried: number;
  readonly failed: number;
  readonly discarded: number;
}

@Injectable()
export class WebhookDispatcherService {
  private readonly logger = new Logger(WebhookDispatcherService.name);
  /** Jitter en [0,1): inyectable en tests. */
  random: () => number = Math.random;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly signer: WebhookSignerService,
    private readonly metrics: WebhookMetricsService,
  ) {}

  /** Un ciclo: reclama hasta `dispatchBatch` entregas vencidas y hace un intento de cada una. */
  async runOnce(): Promise<DispatchSummary> {
    const now = this.clock.nowDate();
    const due = await this.prisma.webhookDelivery.findMany({
      where: {
        status: "pending",
        nextAttemptAt: { lte: now },
        OR: [{ lockedUntil: null }, { lockedUntil: { lt: now } }],
      },
      orderBy: { nextAttemptAt: "asc" },
      take: this.config.webhooks.dispatchBatch,
    });
    const sum = { claimed: 0, delivered: 0, retried: 0, failed: 0, discarded: 0 };
    for (const row of due) {
      // Compare-and-set: si otra réplica ya la tomó o la resolvió, `count` es 0 y se sigue.
      const claim = await this.prisma.webhookDelivery.updateMany({
        where: {
          id: row.id,
          status: "pending",
          attempts: row.attempts,
          nextAttemptAt: { lte: now },
          OR: [{ lockedUntil: null }, { lockedUntil: { lt: now } }],
        },
        data: { lockedUntil: new Date(now.getTime() + LEASE_MS) },
      });
      if (claim.count !== 1) continue;
      sum.claimed += 1;
      try {
        const outcome = await this.attempt(row);
        sum[outcome] += 1;
      } catch {
        // Fallo inesperado: se libera el lease con un reintento corto; no se pierde la entrega.
        this.logger.error("Falló el procesamiento de una entrega de webhook");
        await this.prisma.webhookDelivery.updateMany({
          where: { id: row.id, status: "pending" },
          data: { lockedUntil: null, nextAttemptAt: new Date(now.getTime() + 30_000) },
        });
        sum.retried += 1;
        this.metrics.delivery("retried", "UNEXPECTED");
      }
    }
    return sum;
  }

  private async attempt(
    row: WebhookDelivery,
  ): Promise<"delivered" | "retried" | "failed" | "discarded"> {
    const endpoint = await this.prisma.webhookEndpoint.findFirst({ where: { id: row.endpointId } });
    const event = await this.prisma.webhookEvent.findFirst({ where: { id: row.eventId } });
    if (endpoint?.deletedAt !== null) {
      return this.settle(row, { status: "discarded", lastError: "ENDPOINT_DELETED" });
    }
    if (event === null || definitionOf(event.type) === undefined) {
      return this.settle(row, { status: "discarded", lastError: "EVENT_UNKNOWN" });
    }
    const now = this.clock.nowDate();
    if (endpoint.status !== "active") {
      await this.prisma.webhookDelivery.update({
        where: { id: row.id },
        data: {
          lockedUntil: null,
          nextAttemptAt: new Date(now.getTime() + INACTIVE_RECHECK_MS),
        },
      });
      this.metrics.delivery("retried", "ENDPOINT_INACTIVE");
      return "retried";
    }
    const tenant = await this.prisma.tenant.findFirst({ where: { id: row.tenantId } });
    if (tenant === null) return this.settle(row, { status: "discarded", lastError: "TENANT_GONE" });
    const envelope = buildEnvelope(event, tenant.publicId);
    const attemptNo = row.attempts + 1;
    const body = Buffer.from(JSON.stringify(envelope), "utf8");
    let status = 0;
    let retryAfterMs: number | undefined;
    let errorCode: string | null = null;
    let transient = false;
    const started = Date.now();
    try {
      const res = await this.signer.deliverOnce(
        {
          tenant: tenant.publicId,
          endpointId: webhookSigningId(endpoint.endpointId, endpoint.secretGeneration),
          url: endpoint.url,
        },
        body,
        eventHeaders(envelope, attemptNo),
      );
      status = res.status;
      this.metrics.attempt(status, Date.now() - started);
      if (res.status < 400) {
        return await this.settle(
          row,
          {
            status: "delivered",
            attempts: attemptNo,
            lastStatus: status,
            lastError: null,
            deliveredAt: now,
          },
          endpoint,
        );
      }
      errorCode = `HTTP_${String(status)}`;
      transient = isRetryableStatus(status);
      const ra = Number(res.headers.get("retry-after"));
      if (Number.isFinite(ra) && ra >= 0) retryAfterMs = ra * 1000;
    } catch (e) {
      if (!(e instanceof OutboundError)) throw e;
      if (e.httpStatus !== undefined) {
        // El receptor respondió (5xx o redirección): se guarda el estado HTTP real, no "red (0)".
        status = e.httpStatus;
        this.metrics.attempt(status, Date.now() - started);
        errorCode = `HTTP_${String(status)}`;
        transient = isRetryableStatus(status);
      } else {
        if (e.code !== "CIRCUIT_OPEN") this.metrics.attempt(0, Date.now() - started);
        errorCode = e.code;
        transient = RETRYABLE_ERRORS.has(e.code);
      }
      if (e.code === "CIRCUIT_OPEN") {
        // No se intentó: no gasta un intento, se vuelve a mirar cuando el circuito se enfríe.
        await this.prisma.webhookDelivery.update({
          where: { id: row.id },
          data: {
            lockedUntil: null,
            lastError: "CIRCUIT_OPEN",
            nextAttemptAt: new Date(
              now.getTime() + this.config.outbound.breakerCooldownSeconds * 1000,
            ),
          },
        });
        this.metrics.delivery("retried", "CIRCUIT_OPEN");
        return "retried";
      }
    }
    if (!transient) {
      return this.settle(
        row,
        {
          status: "failed",
          attempts: attemptNo,
          lastStatus: status,
          lastError: errorCode,
        },
        endpoint,
      );
    }
    if (attemptNo > endpoint.maxRetries) {
      return this.settle(
        row,
        {
          status: "failed",
          attempts: attemptNo,
          lastStatus: status,
          lastError: "RETRIES_EXHAUSTED",
        },
        endpoint,
      );
    }
    const wait = backoffDelayMs(attemptNo - 1, endpoint, this.random);
    const delay =
      retryAfterMs === undefined
        ? wait
        : Math.min(endpoint.backoffMaxMs, Math.max(wait, retryAfterMs));
    await this.prisma.webhookDelivery.update({
      where: { id: row.id },
      data: {
        attempts: attemptNo,
        lockedUntil: null,
        lastAttemptAt: now,
        lastStatus: status,
        lastError: errorCode,
        nextAttemptAt: new Date(now.getTime() + delay),
      },
    });
    await this.touchEndpoint(endpoint, status, now);
    this.metrics.delivery("retried", errorCode);
    return "retried";
  }

  private async settle(
    row: WebhookDelivery,
    data: {
      status: "delivered" | "failed" | "discarded";
      attempts?: number;
      lastStatus?: number;
      lastError: string | null;
      deliveredAt?: Date;
    },
    endpoint?: WebhookEndpoint,
  ): Promise<"delivered" | "failed" | "discarded"> {
    const now = this.clock.nowDate();
    await this.prisma.webhookDelivery.update({
      where: { id: row.id },
      data: { ...data, lockedUntil: null, lastAttemptAt: now },
    });
    if (endpoint !== undefined && data.lastStatus !== undefined) {
      await this.touchEndpoint(endpoint, data.lastStatus, now);
    }
    this.metrics.delivery(data.status, data.lastError);
    return data.status;
  }

  /** Resumen de la última entrega del endpoint (estado HTTP y fecha; sin cuerpos). */
  private async touchEndpoint(e: WebhookEndpoint, status: number, at: Date): Promise<void> {
    await this.prisma.webhookEndpoint.update({
      where: { id: e.id },
      data: { lastStatus: status, lastDeliveryAt: at },
    });
  }
}
