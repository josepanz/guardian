// Router mínimo por `pathname`. Patrón: tabla de rutas cerrada — solo existen las pantallas
// listadas; el resto cae en "no encontrado". Sin dependencias: son pocas rutas y el estado vive en
// la URL (nunca en el almacenamiento del navegador). Cada ruta lleva su `screenId` del catálogo de
// theming (`admin-*`, ver docs/THEMING.md): es el `data-gd-screen` de la raíz de la pantalla.
export type RouteName =
  | "home"
  | "tenants"
  | "users"
  | "roles"
  | "clients"
  | "oauth-clients"
  | "trusted-issuers"
  | "webhooks"
  | "consumers"
  | "sources"
  | "captcha"
  | "providers"
  | "master-keys"
  | "signing-keys"
  | "maintenance"
  | "audit"
  | "data-audit"
  | "approvals"
  | "login-policy"
  | "branding"
  | "not-found";

export interface RouteDef {
  readonly name: Exclude<RouteName, "not-found">;
  readonly path: string;
  readonly title: string;
  /** Pantalla del catálogo de theming (`SCREEN_IDS` del servidor). */
  readonly screenId: string;
  /** Permiso que habilita el ítem del menú (la autoridad real es el servidor). */
  readonly permission: string | undefined;
}

export const ROUTES: readonly RouteDef[] = [
  { name: "home", path: "/", title: "Inicio", screenId: "admin-home", permission: undefined },
  {
    name: "tenants",
    path: "/tenants",
    title: "Tenants",
    screenId: "admin-tenants",
    permission: "tenants:read",
  },
  {
    name: "users",
    path: "/users",
    title: "Usuarios",
    screenId: "admin-users",
    permission: "users:read",
  },
  {
    name: "roles",
    path: "/roles",
    title: "Roles",
    screenId: "admin-roles",
    permission: "roles:read",
  },
  {
    name: "clients",
    path: "/clients",
    title: "Clients",
    screenId: "admin-clients",
    permission: "api-clients:read",
  },
  {
    name: "oauth-clients",
    path: "/oauth-clients",
    title: "Clientes OAuth",
    screenId: "admin-oauth-clients",
    permission: "clients:read",
  },
  {
    name: "trusted-issuers",
    path: "/trusted-issuers",
    title: "Emisores de confianza",
    screenId: "admin-trusted-issuers",
    permission: "trusted-issuers:read",
  },
  {
    name: "webhooks",
    path: "/webhooks",
    title: "Webhooks",
    screenId: "admin-webhooks",
    permission: "webhooks:read",
  },
  {
    name: "consumers",
    path: "/consumers",
    title: "Consumers",
    screenId: "admin-consumers",
    permission: "consumers:read",
  },
  {
    name: "sources",
    path: "/sources",
    title: "Identidades",
    screenId: "admin-sources",
    permission: "identity-sources:read",
  },
  {
    name: "captcha",
    path: "/captcha",
    title: "Captcha",
    screenId: "admin-captcha",
    permission: "captcha:read",
  },
  {
    name: "login-policy",
    path: "/login-policy",
    title: "Política de login",
    screenId: "admin-login-policy",
    permission: "login-policy:read",
  },
  {
    name: "providers",
    path: "/providers",
    title: "Notificaciones",
    screenId: "admin-providers",
    permission: "notification-providers:read",
  },
  {
    name: "master-keys",
    path: "/master-keys",
    title: "Master keys",
    screenId: "admin-master-keys",
    permission: "master-keys:read",
  },
  {
    name: "signing-keys",
    path: "/signing-keys",
    title: "Claves de firma",
    screenId: "admin-signing-keys",
    permission: "signing-keys:read",
  },
  {
    name: "maintenance",
    path: "/maintenance",
    title: "Mantenimiento",
    screenId: "admin-maintenance",
    permission: "maintenance:purge",
  },
  {
    name: "branding",
    path: "/branding",
    title: "Branding",
    screenId: "admin-branding",
    permission: "branding:read",
  },
  {
    name: "audit",
    path: "/audit",
    title: "Auditoría",
    screenId: "admin-audit",
    permission: "audit:read",
  },
  {
    name: "data-audit",
    path: "/data-audit",
    title: "Auditoría de datos",
    screenId: "admin-data-audit",
    permission: "data-audit:read",
  },
  {
    name: "approvals",
    path: "/approvals",
    title: "Aprobaciones",
    screenId: "admin-approvals",
    permission: "maker-checker:read",
  },
];

export function resolveRoute(pathname: string): RouteName {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return ROUTES.find((r) => r.path === clean)?.name ?? "not-found";
}
