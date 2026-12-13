// Vite de login-ui. En desarrollo el proxy hace que la UI y el auth-server compartan origen
// (patrón BFF: cookies y CSRF same-site). En el build se agrega el `<link>` de `/theme/custom.css`
// DESPUÉS del CSS del bundle (orden `post`); la CSP la envía nginx como cabecera (ver csp.ts).
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { buildCsp, injectCustomCss } from "./csp.ts";

const customCssPlugin: Plugin = {
  name: "guardian-custom-css",
  transformIndexHtml: { order: "post", handler: (html) => injectCustomCss(html) },
};

const AUTH_SERVER = "http://localhost:3000";

export default defineConfig({
  plugins: [react(), customCssPlugin],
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
  // `vite preview` (e2e) se comporta como producción: la CSP va como cabecera, igual que con nginx.
  preview: { headers: { "Content-Security-Policy": buildCsp() } },
  build: { sourcemap: false, target: "es2023" },
});
