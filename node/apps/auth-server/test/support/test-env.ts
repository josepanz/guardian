// Entorno de pruebas: configuración mínima válida y una master key obviamente falsa.
import { parseEnv, type AppConfig, type RawEnv } from "../../src/core/config";

/** 32 bytes de valor fijo y evidentemente de prueba (no es una clave real). */
export const TEST_ROOT_HEX = "11".repeat(32);

export const BASE_ENV: RawEnv = {
  NODE_ENV: "test",
  GUARDIAN_DATABASE_URL: "postgresql://test:test@localhost:5432/test",
  GUARDIAN_ROOT_V1: TEST_ROOT_HEX,
  LOG_LEVEL: "error",
  // El despachador de webhooks se dispara a mano en los tests (determinismo).
  WEBHOOKS_DISPATCH_ENABLED: "false",
};

export function testConfig(overrides: RawEnv = {}): AppConfig {
  return parseEnv({ ...BASE_ENV, ...overrides });
}
