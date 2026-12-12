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
  "signing-keys:*",
  "captcha:*",
  "audit:read",
  "sessions:*",
  "consumers:*",
  "sources:*",
  "memberships:*",
  "permissions:*",
  "maker-checker:*",
];

export const ADMIN_ROLE_NAME = "admin";
