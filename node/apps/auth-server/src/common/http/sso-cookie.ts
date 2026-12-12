// Cookie de la sesión de navegador del auth-server (SSO). Es propia del servidor de autorización
// (no forma parte de TOKENS.md ni de las librerías cliente): `__Host-gdn_sso`, HttpOnly, Secure,
// Path=/ y SameSite=Lax — Lax y no Strict porque `/oauth2/authorize` se alcanza por una
// navegación de primer nivel desde otro sitio (el cliente), y con Strict el navegador no la
// enviaría. El valor es opaco (base64url); nunca lleva datos.
export const SSO_COOKIE = "__Host-gdn_sso";

const VALUE = /^[A-Za-z0-9_-]{16,128}$/;

export function serializeSsoCookie(value: string, maxAgeSeconds: number): string {
  if (!VALUE.test(value) || !Number.isSafeInteger(maxAgeSeconds) || maxAgeSeconds <= 0) {
    throw new Error("SSO_COOKIE_INVALID");
  }
  return `${SSO_COOKIE}=${value}; Path=/; Max-Age=${String(maxAgeSeconds)}; Secure; HttpOnly; SameSite=Lax`;
}

export function clearSsoCookie(): string {
  return `${SSO_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}
