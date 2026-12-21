// Pantallas de login-ui (subconjunto del catálogo `SCREEN_IDS` del servidor, v1). Mapeo:
// login (también registro y verificación de correo), mfa (también el alta de factores), passkey
// (sección de passkey dentro de login), recovery (restablecer contraseña), consent, account, error,
// logout, device (ingreso del código del device grant, RFC 8628), terms (aceptación de términos, 19d). Ver docs/THEMING.md.
export const LOGIN_UI_SCREENS = [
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
export type ScreenId = (typeof LOGIN_UI_SCREENS)[number];
