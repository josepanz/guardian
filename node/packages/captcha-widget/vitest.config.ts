import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
    environment: "jsdom",
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/test/**", "src/main.tsx"],
      reporter: ["text-summary", "json-summary"],
      // Valores alcanzados menos un margen: no se baja (ver docs/WORKPLAN.md, oleada 12).
      thresholds: { statements: 55, branches: 50, functions: 50, lines: 55 },
    },
  },
});
