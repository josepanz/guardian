// Ajustes de autenticación por tenant (`Tenant.settings.auth`). Patrón: value object parseado de un
// JSON de la base (no confiable): lo inválido se ignora y cae al default seguro (apagado).
//   { auth: { passkeyLogin: boolean } }   passkeyLogin: login sin contraseña con passkey (WebAuthn).
export interface TenantAuthSettings {
  readonly passkeyLogin: boolean;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export function parseAuthSettings(settings: unknown): TenantAuthSettings {
  const auth = isRecord(settings) && isRecord(settings.auth) ? settings.auth : {};
  return { passkeyLogin: auth.passkeyLogin === true };
}
