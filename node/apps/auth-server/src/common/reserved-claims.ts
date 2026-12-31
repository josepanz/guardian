// Claims reservados: los fija el servidor en sus tokens (TOKENS §1) y ningún atributo externo ni
// regla de mapeo puede agregarlos ni sobrescribirlos. Patrón: lista cerrada compartida por la
// configuración (allowlist de claims mapeados) y por las reglas `map` de las fuentes de identidad.
export const RESERVED_CLAIMS: ReadonlySet<string> = new Set([
  "sub",
  "iss",
  "aud",
  "exp",
  "iat",
  "nbf",
  "jti",
  "scope",
  // Permisos del recurso pedido (oleada 18b): los calcula el servidor desde el catálogo.
  "permissions",
  "cnf",
  "tenant",
  // Namespace de los atributos extensibles (oleada 22): un claim mapeado no puede ocuparlo.
  "ext",
  // el resto de los claims propios del token (TOKENS §1) y del protocolo
  "tid",
  "client_id",
  "sid",
  "amr",
  "acr",
  "auth_time",
  "act",
  // grant de atestación de app: los fija solo el servidor
  "att",
  "att_verdict",
  "azp",
  "nonce",
  "at_hash",
  "c_hash",
  "email",
  "email_verified",
  "name",
  "pqs",
  "typ",
  "kid",
  "alg",
]);

export const CLAIM_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

export const isReservedClaim = (name: string): boolean => RESERVED_CLAIMS.has(name.toLowerCase());
