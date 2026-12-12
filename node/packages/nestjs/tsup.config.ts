import { defineConfig } from "tsup";

// Dual ESM/CJS con tipos. Subpaths con peers opcionales: el paquete raíz no los importa.
export default defineConfig({
  entry: ["src/index.ts", "src/captcha.ts", "src/mfa.ts", "src/passport.ts", "src/bff.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "node22",
  external: ["@josepanz/guardian-core", "@nestjs/common", "@nestjs/core"],
});
