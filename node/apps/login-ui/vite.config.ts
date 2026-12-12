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
    // `changeOrigin: false` conserva el Host de la UI: el BFF del servidor elige el `redirect_uri`
    // registrado por el host de la request (como el nginx de producción con `$http_host`).
    proxy: {
      "/oauth2": { target: AUTH_SERVER, changeOrigin: false },
      "/v1": { target: AUTH_SERVER, changeOrigin: false },
      "/.well-known": { target: AUTH_SERVER, changeOrigin: false },
    },
  },
  build: { sourcemap: false, target: "es2023" },
});
