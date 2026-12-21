// Verificación de access tokens de guardian con `jose` (sin librerías de guardian).
// Reglas: alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia corta,
// JWKS en caché con refresco (limitado) ante un kid desconocido, y los tokens atados (cnf) se rechazan.
import { createRemoteJWKSet, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";

export const ISSUER = "https://auth.example.com";
export const AUDIENCE = "https://api.example.com";

/** Niveles de garantía de guardian, de menor a mayor. */
const ACR_LEVELS = ["urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3"] as const;

export class AuthError extends Error {
  constructor(
    readonly status: 401 | 403,
    readonly wwwAuthenticate?: string,
  ) {
    super(status === 401 ? "unauthorized" : "forbidden");
  }
}

export interface VerifierOptions {
  readonly issuer?: string;
  readonly audience?: string;
  /** Solo para pruebas: reemplaza la JWKS remota. */
  readonly keys?: JWTVerifyGetKey;
}

export interface AccessClaims extends JWTPayload {
  readonly permissions?: unknown;
  readonly acr?: unknown;
  readonly auth_time?: unknown;
  readonly scope?: unknown;
}

export function createVerifier(
  options: VerifierOptions = {},
): (token: string) => Promise<AccessClaims> {
  const issuer = options.issuer ?? ISSUER;
  const audience = options.audience ?? AUDIENCE;
  // createRemoteJWKSet cachea la JWKS y, ante un kid desconocido, la vuelve a pedir como mucho
  // una vez por `cooldownDuration` (así un atacante no fuerza una descarga por request).
  const keys =
    options.keys ??
    createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`), {
      cooldownDuration: 30_000,
      cacheMaxAge: 600_000,
      timeoutDuration: 5_000,
    });
  return async (token) => {
    try {
      const { payload } = await jwtVerify(token, keys, {
        issuer,
        audience,
        algorithms: ["ES256", "RS256"], // lista cerrada: nunca "none" ni HS*
        typ: "at+jwt",
        clockTolerance: 30, // segundos, <= 60
        requiredClaims: ["exp", "iat", "sub"],
      });
      // Un token atado a una clave (DPoP/mTLS) exige validar la prueba de posesión: sin eso, se rechaza.
      if (payload["cnf"] !== undefined) throw new AuthError(401);
      return payload;
    } catch (e) {
      if (e instanceof AuthError) throw e;
      if (e instanceof errors.JOSEError) throw new AuthError(401);
      throw e; // fallo de red al pedir la JWKS u otro error propio: no es "token inválido"
    }
  };
}

/** Cubre `required` con `granted`: igualdad o comodín final por prefijo (orders:* cubre orders:read). */
export function covers(granted: string, required: string): boolean {
  return (
    granted === required || (granted.endsWith(":*") && required.startsWith(granted.slice(0, -1)))
  );
}

/** 403 si el token no trae el permiso (el usuario está autenticado pero no autorizado). */
export function requirePermission(claims: AccessClaims, required: string): void {
  const granted = Array.isArray(claims.permissions) ? (claims.permissions as unknown[]) : [];
  if (!granted.some((g) => typeof g === "string" && covers(g, required))) throw new AuthError(403);
}

/** 401 con el desafío RFC 9470 si el `acr` del token no alcanza (o la autenticación es vieja). */
export function requireAcr(claims: AccessClaims, acr: string, maxAgeSeconds?: number): void {
  const need = ACR_LEVELS.indexOf(acr as (typeof ACR_LEVELS)[number]);
  const have =
    typeof claims.acr === "string"
      ? ACR_LEVELS.indexOf(claims.acr as (typeof ACR_LEVELS)[number])
      : -1;
  const authTime = typeof claims.auth_time === "number" ? claims.auth_time : 0;
  const stale = maxAgeSeconds !== undefined && Date.now() / 1000 - authTime > maxAgeSeconds;
  if (need < 0 || have < need || stale) {
    const params = [
      'error="insufficient_user_authentication"',
      `acr_values="${acr}"`,
      ...(maxAgeSeconds === undefined ? [] : [`max_age="${String(maxAgeSeconds)}"`]),
    ];
    throw new AuthError(401, `Bearer ${params.join(", ")}`);
  }
}
