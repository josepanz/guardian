// Router mínimo por `pathname`. Patrón: tabla de rutas cerrada — solo existen las pantallas
// listadas; el resto cae en "no encontrado". Sin dependencias: son pocas rutas y el estado vive en
// la URL (nunca en el almacenamiento del navegador). Cada ruta lleva su `screenId` del catálogo de
// theming (`admin-*`, ver docs/THEMING.md): es el `data-gd-screen` de la raíz de la pantalla.
import type { MessageKey } from "./i18n";

export type RouteName =
  | "home"
  | "tenants"
  | "users"
  | "roles"
  | "clients"
  | "oauth-clients"
  | "trusted-issuers"
  | "webhooks"
  | "email-rules"
  | "resources"
  | "legal"
  | "attributes"
  | "consumers"
  | "sources"
  | "captcha"
  | "captcha-config"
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
  /** Clave i18n del título (menú y encabezado). */
  readonly titleKey: MessageKey;
  /** Pantalla del catálogo de theming (`SCREEN_IDS` del servidor). */
  readonly screenId: string;
  /** Permiso que habilita el ítem del menú (la autoridad real es el servidor). */
  readonly permission: string | undefined;
}

export const ROUTES: readonly RouteDef[] = [
  {
    name: "home",
    path: "/",
    titleKey: "route.home",
    screenId: "admin-home",
    permission: undefined,
  },
  {
    name: "tenants",
    path: "/tenants",
    titleKey: "route.tenants",
    screenId: "admin-tenants",
    permission: "tenants:read",
  },
  {
    name: "users",
    path: "/users",
    titleKey: "route.users",
    screenId: "admin-users",
    permission: "users:read",
  },
  {
    name: "roles",
    path: "/roles",
    titleKey: "route.roles",
    screenId: "admin-roles",
    permission: "roles:read",
  },
  {
    name: "clients",
    path: "/clients",
    titleKey: "route.clients",
    screenId: "admin-clients",
    permission: "api-clients:read",
  },
  {
    name: "oauth-clients",
    path: "/oauth-clients",
    titleKey: "route.oauth-clients",
    screenId: "admin-oauth-clients",
    permission: "clients:read",
  },
  {
    name: "trusted-issuers",
    path: "/trusted-issuers",
    titleKey: "route.trusted-issuers",
    screenId: "admin-trusted-issuers",
    permission: "trusted-issuers:read",
  },
  {
    name: "webhooks",
    path: "/webhooks",
    titleKey: "route.webhooks",
    screenId: "admin-webhooks",
    permission: "webhooks:read",
  },
  {
    name: "email-rules",
    path: "/email-rules",
    titleKey: "route.email-rules",
    screenId: "admin-email-rules",
    permission: "email-rules:read",
  },
  {
    name: "resources",
    path: "/resources",
    titleKey: "route.resources",
    screenId: "admin-resources",
    permission: "resources:read",
  },
  {
    name: "legal",
    path: "/legal",
    titleKey: "route.legal",
    screenId: "admin-legal",
    permission: "legal:read",
  },
  {
    name: "attributes",
    path: "/attributes",
    titleKey: "route.attributes",
    screenId: "admin-attributes",
    permission: "attributes:read",
  },
  {
    name: "consumers",
    path: "/consumers",
    titleKey: "route.consumers",
    screenId: "admin-consumers",
    permission: "consumers:read",
  },
  {
    name: "sources",
    path: "/sources",
    titleKey: "route.sources",
    screenId: "admin-sources",
    permission: "identity-sources:read",
  },
  {
    name: "captcha",
    path: "/captcha",
    titleKey: "route.captcha",
    screenId: "admin-captcha",
    permission: "captcha:read",
  },
  {
    name: "login-policy",
    path: "/login-policy",
    titleKey: "route.login-policy",
    screenId: "admin-login-policy",
    permission: "login-policy:read",
  },
  {
    name: "providers",
    path: "/providers",
    titleKey: "route.providers",
    screenId: "admin-providers",
    permission: "notification-providers:read",
  },
  {
    name: "master-keys",
    path: "/master-keys",
    titleKey: "route.master-keys",
    screenId: "admin-master-keys",
    permission: "master-keys:read",
  },
  {
    name: "signing-keys",
    path: "/signing-keys",
    titleKey: "route.signing-keys",
    screenId: "admin-signing-keys",
    permission: "signing-keys:read",
  },
  {
    name: "maintenance",
    path: "/maintenance",
    titleKey: "route.maintenance",
    screenId: "admin-maintenance",
    permission: "maintenance:purge",
  },
  {
    name: "branding",
    path: "/branding",
    titleKey: "route.branding",
    screenId: "admin-branding",
    permission: "branding:read",
  },
  {
    name: "audit",
    path: "/audit",
    titleKey: "route.audit",
    screenId: "admin-audit",
    permission: "audit:read",
  },
  {
    name: "data-audit",
    path: "/data-audit",
    titleKey: "route.data-audit",
    screenId: "admin-data-audit",
    permission: "data-audit:read",
  },
  {
    name: "approvals",
    path: "/approvals",
    titleKey: "route.approvals",
    screenId: "admin-approvals",
    permission: "maker-checker:read",
  },
];

const CAPTCHA_CONFIG = /^\/captcha\/([A-Za-z0-9_-]{1,64})\/config$/;

/** Id público del sitio de `/captcha/:siteId/config` (ruta dinámica, fuera del menú). */
export function captchaConfigSiteId(pathname: string): string | undefined {
  return CAPTCHA_CONFIG.exec(pathname.replace(/\/+$/, ""))?.[1];
}

export function resolveRoute(pathname: string): RouteName {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  if (captchaConfigSiteId(clean) !== undefined) return "captcha-config";
  return ROUTES.find((r) => r.path === clean)?.name ?? "not-found";
}
