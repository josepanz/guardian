// Métricas del despachador del outbox (20f). Patrón: instrumentos de OpenTelemetry (`core/telemetry/meter`) — sin SDK
// registrado son no-op (costo cero); con `OTEL_ENABLED=true` el SDK exporta lo que el operador elija
// por entorno (`OTEL_METRICS_EXPORTER=otlp|prometheus`, ver el capítulo 12). Cardinalidad ACOTADA: las
// etiquetas salen de conjuntos cerrados (resultado, motivo, clase de estado); nunca el endpoint, el
// tenant, la URL ni el evento. Una métrica que falla NUNCA tumba una entrega.
//  - guardian.webhook.deliveries   (counter)   resultado final o reprogramación: outcome, reason
//  - guardian.webhook.attempts     (counter)   intentos HTTP: result (success|http_4xx|http_5xx|error)
//  - guardian.webhook.attempt.duration (histogram, ms) latencia del intento HTTP
//  - guardian.webhook.pending      (gauge)     entregas `pending` (réplicas que despachan)
//  - guardian.webhook.oldest_pending_age (gauge, s) atraso de la entrega vencida más vieja
import { Inject, Injectable, Logger, Optional, type OnModuleInit } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { getMeter, type Attributes, type Meter } from "../../core/telemetry/meter";

/** Inyectable en tests: un `Meter` falso. */
export const WEBHOOK_METER = Symbol("WEBHOOK_METER");

export type DeliveryOutcome = "delivered" | "retried" | "failed" | "discarded";

const KNOWN_REASONS = new Set([
  "NETWORK",
  "TIMEOUT",
  "CIRCUIT_OPEN",
  "RETRIES_EXHAUSTED",
  "ENDPOINT_DELETED",
  "EVENT_UNKNOWN",
  "TENANT_GONE",
  "ENDPOINT_INACTIVE",
  "UNEXPECTED",
]);

/** Motivo de cardinalidad acotada: códigos conocidos, `http_4xx`/`http_5xx`, `none` u `other`. */
export function reasonLabel(code: string | null | undefined): string {
  if (code === null || code === undefined || code === "") return "none";
  if (KNOWN_REASONS.has(code)) return code.toLowerCase();
  const http = /^HTTP_(\d{3})$/.exec(code);
  if (http !== null) return statusClass(Number(http[1]));
  return "other";
}

/** `success` (<400), `http_4xx`, `http_5xx` u `error` (sin respuesta). */
export function statusClass(status: number): string {
  if (status >= 500) return "http_5xx";
  if (status >= 400) return "http_4xx";
  if (status > 0) return "success";
  return "error";
}

@Injectable()
export class WebhookMetricsService implements OnModuleInit {
  private readonly logger = new Logger(WebhookMetricsService.name);
  private readonly meter: Meter;
  private readonly deliveries;
  private readonly attempts;
  private readonly duration;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    @Optional() @Inject(WEBHOOK_METER) meter?: Meter,
  ) {
    this.meter = meter ?? getMeter("guardian.webhooks");
    this.deliveries = this.meter.createCounter("guardian.webhook.deliveries", {
      description: "Entregas del outbox por resultado (delivered, retried, failed, discarded)",
    });
    this.attempts = this.meter.createCounter("guardian.webhook.attempts", {
      description: "Intentos HTTP de entrega por clase de resultado",
    });
    this.duration = this.meter.createHistogram("guardian.webhook.attempt.duration", {
      description: "Latencia del intento HTTP de entrega",
      unit: "ms",
    });
  }

  /** Los gauges consultan la base: solo en las réplicas que despachan (evita contarlos N veces). */
  onModuleInit(): void {
    if (!this.config.webhooks.dispatchEnabled) return;
    const pending = this.meter.createObservableGauge("guardian.webhook.pending", {
      description: "Entregas pendientes en el outbox",
    });
    const age = this.meter.createObservableGauge("guardian.webhook.oldest_pending_age", {
      description: "Atraso de la entrega vencida más vieja",
      unit: "s",
    });
    this.meter.addBatchObservableCallback(
      async (result) => {
        try {
          const snapshot = await this.snapshot();
          result.observe(pending, snapshot.pending);
          result.observe(age, snapshot.oldestAgeSeconds);
        } catch {
          this.logger.warn("No se pudo leer el estado del outbox para las métricas");
        }
      },
      [pending, age],
    );
  }

  /** Entregas pendientes y atraso (segundos) de la vencida más vieja; 0 si no hay. */
  async snapshot(): Promise<{ pending: number; oldestAgeSeconds: number }> {
    const now = this.clock.nowDate();
    const [pending, oldest] = await Promise.all([
      this.prisma.webhookDelivery.count({ where: { status: "pending" } }),
      this.prisma.webhookDelivery.findFirst({
        where: { status: "pending", nextAttemptAt: { lte: now } },
        orderBy: { nextAttemptAt: "asc" },
      }),
    ]);
    const lagMs = oldest === null ? 0 : Math.max(0, now.getTime() - oldest.nextAttemptAt.getTime());
    return { pending, oldestAgeSeconds: Math.floor(lagMs / 1000) };
  }

  delivery(outcome: DeliveryOutcome, code?: string | null): void {
    this.safe(() => {
      this.deliveries.add(1, { outcome, reason: reasonLabel(code) });
    });
  }

  /** Un intento HTTP: `status` 0 = sin respuesta (red, timeout, host no permitido). */
  attempt(status: number, durationMs: number): void {
    this.safe(() => {
      const attrs: Attributes = { result: statusClass(status) };
      this.attempts.add(1, attrs);
      this.duration.record(Math.max(0, durationMs), attrs);
    });
  }

  private safe(fn: () => void): void {
    try {
      fn();
    } catch {
      // una métrica nunca tumba la entrega
    }
  }
}
