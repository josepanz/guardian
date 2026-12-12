// ÚNICO punto del auth-server que lee `process.env` (regla: nada de `process.env` fuera de
// core/config). Patrón: adapter entre el entorno del proceso y la configuración tipada.
import { existsSync } from "node:fs";
import type { AppConfig } from "./app-config";
import { parseEnv, type RawEnv } from "./env.schema";

/** Carga `.env` solo fuera de producción (no pisa variables ya definidas) y valida el entorno. */
export function loadAppConfig(): AppConfig {
  if (process.env["NODE_ENV"] !== "production" && existsSync(".env")) {
    process.loadEnvFile(".env");
  }
  return parseEnv(process.env);
}

/** Entorno crudo del proceso, para los scripts (seed) que necesitan valores fuera de AppConfig. */
export function readProcessEnv(): RawEnv {
  return process.env;
}
