import { defineConfig } from "tsup";

// Dos salidas: (1) ESM/CJS con tipos para npm (índice y adapter React) y (2) un bundle IIFE
// autocontenido que sirve el auth-server en `GET /captcha/v1/api.js`.
export default defineConfig([
  {
    entry: ["src/index.ts", "src/react.tsx", "src/headless.ts"],
    format: ["esm", "cjs"],
    dts: true,
    sourcemap: true,
    target: "es2022",
    platform: "browser",
    external: ["react"],
  },
  {
    entry: { "guardian-captcha": "src/iife.ts" },
    format: ["iife"],
    globalName: "GuardianCaptcha",
    minify: true,
    target: "es2020",
    platform: "browser",
    outExtension: () => ({ js: ".iife.js" }),
  },
]);
