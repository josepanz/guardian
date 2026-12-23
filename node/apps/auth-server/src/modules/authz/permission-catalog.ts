// Catálogo de permisos de administración (`recurso:acción`, comodín `recurso:*`). Patrón: fuente
// única — la usan el seed del tenant demo y el aprovisionamiento de tenants nuevos, para que el
// rol `admin` de cualquier tenant nazca con los mismos permisos.
export const ADMIN_PERMISSIONS: readonly string[] = [
  "tenants:*",
  "users:*",
  "roles:*",
  "clients:*",
  "api-clients:*",
  "client-profiles:*",
  "identity-sources:*",
  "captcha:*",
  "audit:read",
  "audit:verify",
  "data-audit:read",
  "notifications:read",
  "sessions:*",
  "consumers:*",
  "sources:*",
  "memberships:*",
  "permissions:*",
  "maker-checker:*",
  "login-policy:*",
  "branding:*",
  "trusted-issuers:*",
  "webhooks:*",
  "email-rules:*",
  "resources:*",
  "legal:*",
  "attributes:*",
];

export const ADMIN_ROLE_NAME = "admin";

/**
 * Permisos de operación de la plataforma (recursos globales, no de un tenant): el seed los da al
 * admin del tenant demo; los tenants nuevos NO los reciben (no deben ver claves de otros tenants).
 */
export const PLATFORM_PERMISSIONS: readonly string[] = [
  "master-keys:read",
  "master-keys:rotate",
  "master-keys:retire",
  "master-keys:verify",
  "notification-providers:read",
  "notification-providers:create",
  "notification-providers:update",
  "notification-providers:delete",
  "notification-providers:test",
  "data-audit:verify",
  "platform-settings:read",
  "platform-settings:update",
  // Claves de firma de tokens (JWKS): son globales, no de un tenant.
  "signing-keys:read",
  "signing-keys:rotate",
  "signing-keys:retire",
  // Purga bajo demanda de filas vencidas (global).
  "maintenance:purge",
];
