import { defineConfig } from "tsup";

// Dual ESM/CJS con tipos, para consumo desde cualquier toolchain. `cli` es el bin de la ceremonia.
export default defineConfig({
  entry: { index: "src/index.ts", cli: "src/cli.ts" },
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "node18",
  platform: "node",
  shims: true, // `import.meta.url` en el build CJS (carga perezosa del backend PQ)
});
