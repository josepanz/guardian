// OpenTelemetry OPCIONAL. Patrón: carga perezosa (dynamic import) — con OTEL_ENABLED=false no se
// carga el SDK y no hay costo. Debe iniciarse ANTES de crear la app para que la instrumentación
// de http envuelva el servidor. Solo exporta trazas por OTLP/HTTP al endpoint configurado.
import type { AppConfig } from "../config";

export interface TelemetryHandle {
  shutdown(): Promise<void>;
}

export async function startTelemetry(config: AppConfig): Promise<TelemetryHandle | undefined> {
  const { enabled, otlpEndpoint, serviceName } = config.telemetry;
  if (!enabled || otlpEndpoint === undefined) return undefined;
  const [{ NodeSDK }, { OTLPTraceExporter }, { HttpInstrumentation }] = await Promise.all([
    import("@opentelemetry/sdk-node"),
    import("@opentelemetry/exporter-trace-otlp-http"),
    import("@opentelemetry/instrumentation-http"),
  ]);
  const sdk = new NodeSDK({
    serviceName,
    traceExporter: new OTLPTraceExporter({ url: `${otlpEndpoint.replace(/\/+$/, "")}/v1/traces` }),
    instrumentations: [new HttpInstrumentation()],
  });
  sdk.start();
  return { shutdown: () => sdk.shutdown() };
}
