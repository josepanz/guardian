import { defineConfig } from "tsup";

// Dual ESM/CJS con tipos, para consumo desde cualquier toolchain. `cli` es el bin de la ceremonia y
// `access` el subpath apto para navegador (solo módulos puros, sin `node:crypto`).
export default defineConfig({
  entry: { index: "src/index.ts", cli: "src/cli.ts", access: "src/access/browser.ts" },
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "node22",
  platform: "node",
  shims: true, // `import.meta.url` en el build CJS (carga perezosa del backend PQ)
});
