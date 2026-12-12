import { defineConfig } from "tsup";

// Dual ESM/CJS con tipos, para consumo desde cualquier toolchain.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "node18",
});
