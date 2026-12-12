// Router mínimo por `pathname`. Patrón: tabla de rutas cerrada — solo existen las pantallas
// listadas; el resto cae en "no encontrado". Sin dependencias: son pocas rutas y el estado vive en
// la URL (nunca en el almacenamiento del navegador).
export type RouteName =
  | "home"
  | "tenants"
  | "users"
  | "roles"
  | "clients"
  | "consumers"
  | "sources"
  | "captcha"
  | "providers"
  | "master-keys"
  | "audit"
  | "approvals"
  | "not-found";

export interface RouteDef {
  readonly name: Exclude<RouteName, "not-found">;
  readonly path: string;
  readonly title: string;
  /** Permiso que habilita el ítem del menú (la autoridad real es el servidor). */
  readonly permission: string | undefined;
}

export const ROUTES: readonly RouteDef[] = [
  { name: "home", path: "/", title: "Inicio", permission: undefined },
  { name: "tenants", path: "/tenants", title: "Tenants", permission: "tenants:read" },
  { name: "users", path: "/users", title: "Usuarios", permission: "users:read" },
  { name: "roles", path: "/roles", title: "Roles", permission: "roles:read" },
  { name: "clients", path: "/clients", title: "Clients", permission: "api-clients:read" },
  { name: "consumers", path: "/consumers", title: "Consumers", permission: "consumers:read" },
  { name: "sources", path: "/sources", title: "Identidades", permission: "identity-sources:read" },
  { name: "captcha", path: "/captcha", title: "Captcha", permission: "captcha:read" },
  {
    name: "providers",
    path: "/providers",
    title: "Notificaciones",
    permission: "notification-providers:read",
  },
  {
    name: "master-keys",
    path: "/master-keys",
    title: "Master keys",
    permission: "master-keys:read",
  },
  { name: "audit", path: "/audit", title: "Auditoría", permission: "audit:read" },
  {
    name: "approvals",
    path: "/approvals",
    title: "Aprobaciones",
    permission: "maker-checker:read",
  },
];

export function resolveRoute(pathname: string): RouteName {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return ROUTES.find((r) => r.path === clean)?.name ?? "not-found";
}
