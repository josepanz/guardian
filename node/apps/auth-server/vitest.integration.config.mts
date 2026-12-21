// Integración con PostgreSQL y Redis REALES (CI: services del job). Corre los e2e existentes con
// `E2E_REAL_DB=1` más los specs de test/integration. Un solo worker y sin paralelismo entre archivos:
// comparten la base y cada archivo la vacía al arrancar.
import swc from "unplugin-swc";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    swc.vite({
      jsc: {
        target: "es2023",
        parser: { syntax: "typescript", decorators: true },
        transform: { legacyDecorator: true, decoratorMetadata: true },
      },
    }),
  ],
  test: {
    globals: true,
    environment: "node",
    include: [
      // e2e que corren IDÉNTICOS contra la base real (OAuth, API clients, rotación y SSE, permisos).
      // El resto de los e2e arma sus datos con fixtures pensadas para el fake (sin claves foráneas ni
      // reloj de base) y queda fuera hasta que se adapten.
      "test/e2e/api-client-lifecycle.e2e-spec.ts",
      "test/e2e/credentials-rotation-revocation.e2e-spec.ts",
      "test/e2e/oauth-advanced.e2e-spec.ts",
      "test/e2e/oauth-authorize.e2e-spec.ts",
      "test/e2e/route-permissions.e2e-spec.ts",
      "test/integration/**/*.int-spec.ts",
    ],
    // browser-jar: simula la cookie de binding de la interacción (20d) que un navegador reenviaría.
    setupFiles: ["./test/support/silence-logs.ts", "./test/support/browser-jar.ts"],
    fileParallelism: false,
    maxWorkers: 1,
    testTimeout: 60_000,
    hookTimeout: 60_000,
    env: { E2E_REAL_DB: "1" },
  },
});
