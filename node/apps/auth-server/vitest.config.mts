// Vitest con SWC: Nest resuelve la inyección por `design:paramtypes`, que esbuild no emite, así que
// SWC compila los decoradores legacy con metadata. Los paquetes ESM-only (jose, @noble/*) y el
// `require(esm)` del core se resuelven con el cargador nativo de Node: no hace falta ningún mock.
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
    include: ["src/**/*.spec.ts", "prisma/**/*.spec.ts", "test/**/*.e2e-spec.ts"],
    setupFiles: ["./test/support/silence-logs.ts", "./test/support/browser-jar.ts"],
    // Margen para la suite completa bajo carga (Argon2id y servidores locales): el default de 5 s
    // era la causa del test intermitente de password-policy.
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      // main.ts y cli/ son puntos de entrada (los cubren la integración y el humo de compose)
      exclude: ["src/**/*.spec.ts", "src/main.ts", "src/cli/**"],
      reporter: ["text-summary", "json-summary"],
      thresholds: { statements: 80, branches: 70, functions: 80, lines: 80 },
    },
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
