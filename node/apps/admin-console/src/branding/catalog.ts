// Catálogo cerrado de pantallas personalizables (`SCREEN_IDS` del servidor, versión 7; ver
// docs/THEMING.md). Agregar una pantalla sube la versión del catálogo; nunca se reutiliza un id.
// Un test compara estas listas con `branding-schema.ts` del auth-server para que no se desfasen.
import { ROUTES } from "../router";

export const SCREEN_CATALOG_VERSION = 7;

export const ADMIN_SCREEN_IDS: readonly string[] = ROUTES.map((r) => r.screenId);

export const LOGIN_UI_SCREEN_IDS = [
  "login",
  "mfa",
  "passkey",
  "recovery",
  "consent",
  "account",
  "error",
  "logout",
  "device",
  "terms",
] as const;

/** Pantallas que un tenant puede personalizar (login-ui, widget de captcha y notificaciones). */
export const TENANT_SCREEN_IDS: readonly string[] = [
  ...LOGIN_UI_SCREEN_IDS,
  "captcha-widget",
  "email",
  "sms",
];

/** Pantallas de la plataforma (la propia admin-console y el widget de captcha). */
export const PLATFORM_SCREEN_IDS: readonly string[] = [...ADMIN_SCREEN_IDS, "captcha-widget"];
