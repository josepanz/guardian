import { defineConfig } from "tsup";

// Dual ESM/CJS con tipos. Corre en el navegador: sin APIs de Node ni dependencia del core.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "es2023",
  external: ["react", "react/jsx-runtime"],
});
