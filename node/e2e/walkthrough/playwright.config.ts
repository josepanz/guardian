// Recorrido completo (capturas + chequeos) contra una DEMO ya levantada: sin webServer, no corre en el
// CI. Uso: `pnpm --filter ./e2e exec playwright test -c walkthrough/playwright.config.ts`
// Variables: WALK_BASE_URL (http://localhost:3000), WALK_OUT_DIR (capturas, D:\\guardian-qa\\recorrido\\capturas), WALK_RESULTS_DIR (test-results), WALK_DEMO_DIR (carpeta de
// la demo con las contraseñas .qa-admin-password y .demo-users-password), WALK_DEMO_ENV (demo.env).
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: /.*\.walk\.ts/,
  globalSetup: "./support/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  outputDir: process.env.WALK_RESULTS_DIR ?? "D:\\guardian-qa\\recorrido\\test-results",
  use: {
    baseURL: process.env.WALK_BASE_URL ?? "http://localhost:3000",
    locale: "es-AR",
    viewport: { width: 1366, height: 900 },
    trace: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
