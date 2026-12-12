// En desarrollo el proxy hace que la SPA y el auth-server compartan origen (patrón BFF: cookies
// HttpOnly y CSRF same-site). La URL del auth-server se lee acá, no en la librería.
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const AUTH_SERVER = process.env.GUARDIAN_URL ?? "http://localhost:3000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5175,
    proxy: { "/userinfo": AUTH_SERVER, "/oauth2": AUTH_SERVER, "/v1": AUTH_SERVER },
  },
  build: { sourcemap: false, target: "es2023" },
});
