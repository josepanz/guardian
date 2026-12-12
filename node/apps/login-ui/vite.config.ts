// Vite de login-ui. En desarrollo el proxy hace que la UI y el auth-server compartan origen
// (patrón BFF: cookies y CSRF same-site). En el build se inyecta la CSP estricta como meta.
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { injectCspMeta } from "./csp.ts";

const cspPlugin: Plugin = {
  name: "guardian-csp",
  apply: "build",
  transformIndexHtml: (html) => injectCspMeta(html),
};

const AUTH_SERVER = "http://localhost:3000";

export default defineConfig({
  plugins: [react(), cspPlugin],
  server: {
    port: 5174,
    proxy: {
      "/oauth2": AUTH_SERVER,
      "/v1": AUTH_SERVER,
      "/.well-known": AUTH_SERVER,
    },
  },
  build: { sourcemap: false, target: "es2023" },
});
