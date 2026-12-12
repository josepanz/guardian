// Router mínimo por `pathname`. Patrón: tabla de rutas cerrada — solo existen las pantallas
// listadas; cualquier otra ruta cae en el error genérico. Sin dependencia de un router externo
// (son 7 rutas y el estado vive en la URL: `interaction_id` por query).
export type RouteName = "login" | "consent" | "error" | "logout" | "reset" | "register" | "mfa";

const ROUTES: Readonly<Record<string, RouteName>> = {
  "/": "login",
  "/login": "login",
  "/consent": "consent",
  "/error": "error",
  "/logout": "logout",
  "/reset": "reset",
  "/register": "register",
  "/mfa": "mfa",
};

export function resolveRoute(pathname: string): RouteName {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return Object.hasOwn(ROUTES, clean) ? (ROUTES[clean] ?? "error") : "error";
}

/** `interaction_id` opaco de la query; la UI no lo interpreta. */
export function interactionIdFrom(search: string): string | undefined {
  const id = new URLSearchParams(search).get("interaction_id");
  return id !== null && /^[A-Za-z0-9_-]{16,128}$/.test(id) ? id : undefined;
}
