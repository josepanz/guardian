// Catálogo de grants y métodos de autenticación que ofrece el formulario de clientes OAuth. Son DATOS de
// protocolo (nombres que el servidor valida contra su allowlist), no manejo de credenciales: por eso
// viven aparte y las guardas estáticas de "tokens en el código" no escanean este archivo.
export const GRANTS = [
  "authorization_code",
  "refresh_token",
  "client_credentials",
  "urn:ietf:params:oauth:grant-type:token-exchange",
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:device_code",
  "urn:guardian:grant-type:app-attestation",
] as const;

export const AUTH_METHODS = [
  "none",
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
] as const;

/** Métodos que usan un secreto compartido (se rota el secreto). */
export const SECRET_METHODS: readonly string[] = ["client_secret_basic", "client_secret_post"];

/** Grant que se tilda por defecto en el alta. */
export const DEFAULT_GRANT: string = GRANTS[0];
