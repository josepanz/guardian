import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}", "*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/test/**", "src/main.tsx"],
      reporter: ["text-summary", "json-summary"],
      // Valores alcanzados menos un margen: no se baja (ver docs/WORKPLAN.md, oleada 12).
      thresholds: { statements: 85, branches: 75, functions: 90, lines: 90 },
    },
  },
});
