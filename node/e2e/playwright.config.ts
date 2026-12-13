// Playwright contra la pila REAL: auth-server compilado (PostgreSQL y Redis reales, migraciones y seed
// ya aplicados por el pipeline) y login-ui servido con `vite preview` (el proxy same-origin es el del
// propio vite.config.ts) y admin-console en :5175 (misma tecnica). Variables: GUARDIAN_DATABASE_URL, GUARDIAN_REDIS_URL y GUARDIAN_ROOT_V1 (en CI las pone el job).
import { defineConfig, devices } from "@playwright/test";

const env = {
  ...(process.env as Record<string, string>),
  NODE_ENV: "development",
  PORT: "3000",
  ISSUER_URL: "http://localhost:3000",
  LOGIN_UI_URL: "http://localhost:5174",
  ADMIN_CONSOLE_URL: "http://localhost:5175",
  LOG_LEVEL: "warn",
  THROTTLE_LIMIT: "100000",
  FORM_THROTTLE_LIMIT: "10000",
};

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI === undefined ? 0 : 1,
  timeout: 60_000,
  reporter: process.env.CI === undefined ? "list" : [["list"], ["html", { open: "never" }]],
  use: { trace: "retain-on-failure", baseURL: "http://localhost:5174", locale: "es-AR" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "node ../apps/auth-server/dist/main.js",
      url: "http://localhost:3000/health/ready",
      env,
      reuseExistingServer: process.env.CI === undefined,
      timeout: 60_000,
    },
    {
      command:
        "pnpm --filter @josepanz/guardian-login-ui exec vite preview --port 5174 --strictPort",
      url: "http://localhost:5174/",
      reuseExistingServer: process.env.CI === undefined,
      timeout: 60_000,
    },
    {
      command:
        "pnpm --filter @josepanz/guardian-admin-console exec vite preview --port 5175 --strictPort",
      url: "http://localhost:5175/",
      reuseExistingServer: process.env.CI === undefined,
      timeout: 60_000,
    },
  ],
});
