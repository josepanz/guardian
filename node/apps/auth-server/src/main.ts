// Punto de entrada del auth-server. Orden: configuración validada -> telemetría (antes de crear
// la app, para instrumentar http) -> app Nest -> advertencias de arranque -> escuchar.
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { AppModule } from "./app.module";
import { configureApp } from "./bootstrap/configure-app";
import { runStartupTasks } from "./bootstrap/startup-tasks";
import { JsonLogger } from "./common/logging/json-logger";
import { collectStartupWarnings, ConfigError, loadAppConfig, readProcessEnv } from "./core/config";
import { startTelemetry } from "./core/telemetry/tracing";

async function bootstrap(): Promise<void> {
  const config = loadAppConfig();
  const logger = new JsonLogger(config.logLevel);
  // Opt-in (MIGRATE_ON_START / SEED_ON_START): migra y siembra bajo advisory lock antes de crear la app.
  await runStartupTasks(config, logger, readProcessEnv());
  const telemetry = await startTelemetry(config);
  // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment -- Nest tipa sus opciones como clase de datos sin métodos y no la exporta; el body parser se registra en configureApp
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    bodyParser: false,
    logger,
  });
  configureApp(app, config);
  for (const warning of collectStartupWarnings(config)) logger.warn(warning, "Startup");
  await app.listen(config.http.port, config.http.host);
  logger.log(
    `auth-server escuchando en ${config.http.host}:${String(config.http.port)}`,
    "Startup",
  );
  if (telemetry !== undefined) {
    process.once("SIGTERM", () => void telemetry.shutdown());
  }
}

bootstrap().catch((error: unknown) => {
  // Antes de que exista el logger de la app: solo el nombre del error (sin mensaje ni valores).
  const name = error instanceof Error ? error.name : "Error";
  // ConfigError solo lista nombres de variables inválidas, nunca sus valores.
  const problems = error instanceof ConfigError ? error.problems : undefined;
  process.stderr.write(
    `${JSON.stringify({ level: "error", msg: "Fallo de arranque", error: name, problems })}\n`,
  );
  process.exit(1);
});
