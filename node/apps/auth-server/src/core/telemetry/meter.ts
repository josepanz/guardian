// Punto único de acceso a las métricas de OpenTelemetry. `@opentelemetry/api` solo trae instrumentos:
// sin SDK registrado (OTEL_ENABLED=false) son no-op de costo cero; con el SDK (ver `tracing.ts`) se
// exportan por OTLP/Prometheus según las variables estándar OTEL_METRICS_EXPORTER.
// El patrón de capas bloquea cualquier import que termine en `/api`: éste es el paquete de
// OpenTelemetry, no la capa HTTP, y se concentra acá para no repetir la excepción.
// eslint-disable-next-line no-restricted-imports -- `@opentelemetry/api` no es la capa `api` del servidor
import { metrics, type Attributes, type Meter } from "@opentelemetry/api";

export type { Attributes, Meter };

/** Meter por componente (`guardian.webhooks`, ...). */
export const getMeter = (name: string): Meter => metrics.getMeter(name);
