// JWT de acceso (TOKENS §1). Dos caminos con el mismo contrato de rechazo:
//  - `verifyAccessTokenStrict`: verificación pura con el orden normativo de §1.1 (vectores). El `alg`
//    sale de la clave registrada, nunca del header (rechaza `none` y la confusión de algoritmos).
//  - `createRemoteJwksVerifier` / `signAccessToken`: utilidades sobre `jose` (JWKS remota con caché
//    y cooldown, firma ES256). Patrón: adapter sobre la librería, sin criptografía propia.
import { createPublicKey, randomUUID, type KeyObject } from "node:crypto";
import {
  createRemoteJWKSet,
  errors as joseErrors,
  jwtVerify,
  SignJWT,
  type JWTPayload,
} from "jose";
import { b64uDecode, isInt, utf8 } from "./bytes.js";
import { ed25519Verify, es256Verify } from "./asym.js";
import { fail, GuardianError } from "./errors.js";
import { isJsonObject, parseStrictJsonBytes, type JsonObject } from "./json.js";
import { createVerify } from "node:crypto";

export const ACCESS_TOKEN_TYP = "at+jwt";
export const REQUIRED_CLAIMS = [
  "iss",
  "sub",
  "aud",
  "exp",
  "iat",
  "nbf",
  "jti",
  "tid",
  "client_id",
] as const;

export interface PublicJwk {
  readonly kid: string;
  readonly kty: string;
  readonly alg: string;
  readonly crv?: string;
  readonly x?: string;
  readonly y?: string;
  readonly n?: string;
  readonly e?: string;
}

export interface VerifyAccessTokenOptions {
  readonly token: string;
  readonly jwks: readonly PublicJwk[];
  readonly issuer: string;
  readonly audience: string;
  /** Segundos Unix. */
  readonly now: number;
  /** Tolerancia de reloj en segundos (default 0; recomendado ≤ 60). */
  readonly leeway?: number;
}

export interface VerifiedAccessToken {
  readonly sub: string;
  readonly jti: string;
  readonly claims: JsonObject;
}

export function verifySignature(key: PublicJwk, signingInput: Buffer, sig: Buffer): boolean {
  try {
    const ko = createPublicKey({ key: { ...key }, format: "jwk" });
    switch (key.alg) {
      case "ES256":
        return es256Verify(ko, signingInput, sig);
      case "EdDSA":
        return ed25519Verify(ko, signingInput, sig);
      case "RS256":
        return createVerify("sha256").update(signingInput).verify(ko, sig);
      default:
        return false;
    }
  } catch {
    return false;
  }
}

const SUPPORTED_ALGS = ["ES256", "EdDSA", "RS256"];

export function verifyAccessTokenStrict(opts: VerifyAccessTokenOptions): VerifiedAccessToken {
  const parts = opts.token.split(".");
  const [hB64, pB64, sB64] = parts;
  if (parts.length !== 3 || hB64 === undefined || pB64 === undefined || sB64 === undefined) {
    return fail("BAD_FORMAT");
  }
  let header: unknown;
  let payload: unknown;
  let sig: Buffer;
  try {
    header = parseStrictJsonBytes(b64uDecode(hB64));
    payload = parseStrictJsonBytes(b64uDecode(pB64));
    sig = b64uDecode(sB64);
  } catch {
    return fail("BAD_FORMAT");
  }
  if (!isJsonObject(header) || !isJsonObject(payload)) return fail("BAD_FORMAT");
  if (Object.hasOwn(header, "crit")) fail("UNSUPPORTED_CRIT");
  const key = opts.jwks.find((k) => k.kid === header.kid);
  if (key === undefined) return fail("UNKNOWN_KID");
  if (header.alg !== key.alg || !SUPPORTED_ALGS.includes(key.alg)) fail("ALG_MISMATCH");
  if (header.typ !== ACCESS_TOKEN_TYP) fail("BAD_TYP");
  if (!verifySignature(key, utf8(`${hB64}.${pB64}`), sig)) fail("INVALID_SIGNATURE");

  return validateAccessClaims(payload, opts);
}

/** Claims de TOKENS §1.1 (después de la firma): requeridos, `iss`, `aud`, ventana de tiempo y tipos. */
export function validateAccessClaims(
  payload: JsonObject,
  opts: Pick<VerifyAccessTokenOptions, "issuer" | "audience" | "now" | "leeway">,
  required: readonly string[] = REQUIRED_CLAIMS,
): VerifiedAccessToken {
  for (const c of required) if (!Object.hasOwn(payload, c)) fail("MISSING_CLAIM");
  if (payload.iss !== opts.issuer) fail("BAD_ISSUER");
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(opts.audience)) fail("BAD_AUDIENCE");
  const { exp, iat, nbf } = payload;
  if (!isInt(exp) || !isInt(iat) || !isInt(nbf)) return fail("BAD_CLAIM_TYPE");
  const lw = opts.leeway ?? 0;
  if (opts.now >= exp + lw) fail("EXPIRED");
  if (opts.now < nbf - lw) fail("NOT_YET_VALID");
  if (iat > opts.now + lw) fail("IAT_IN_FUTURE");
  const { sub, jti } = payload;
  if (typeof sub !== "string" || typeof jti !== "string") return fail("BAD_CLAIM_TYPE");
  return { sub, jti, claims: payload };
}

// ------------------------------------------------------------------ jose: firma

export interface SignAccessTokenOptions {
  readonly privateKey: KeyObject;
  readonly kid: string;
  readonly issuer: string;
  readonly audience: string | readonly string[];
  readonly subject: string;
  readonly tenantId: string;
  readonly clientId: string;
  /** Claims adicionales (`sid`, `scope`, `amr`, `acr`, `auth_time`, `cnf`…); no pisan los estándar. */
  readonly extraClaims?: Readonly<Record<string, unknown>>;
  /** TTL en segundos: de 300 a 900 (TOKENS §1). */
  readonly ttlSeconds: number;
  /** Mínimo para tokens más cortos (atestación de app, TOKENS §1.3); nunca por debajo de 60. */
  readonly minTtlSeconds?: number;
  /** Segundos Unix. */
  readonly now: number;
  readonly jti?: string;
  /** Algoritmo del header (default ES256); debe corresponder al tipo de `privateKey`. */
  readonly alg?: "ES256" | "RS256" | "EdDSA";
}

export const MIN_ACCESS_TTL_SECONDS = 300;
export const MAX_ACCESS_TTL_SECONDS = 900;

/** Firma un access token ES256 (`typ: at+jwt`, con `kid`). */
export async function signAccessToken(o: SignAccessTokenOptions): Promise<string> {
  if (
    !Number.isInteger(o.ttlSeconds) ||
    o.ttlSeconds < Math.max(60, o.minTtlSeconds ?? MIN_ACCESS_TTL_SECONDS) ||
    o.ttlSeconds > MAX_ACCESS_TTL_SECONDS
  ) {
    return fail("INVALID_TTL");
  }
  const claims: JWTPayload = { ...(o.extraClaims ?? {}), tid: o.tenantId, client_id: o.clientId };
  return new SignJWT(claims)
    .setProtectedHeader({ alg: o.alg ?? "ES256", kid: o.kid, typ: ACCESS_TOKEN_TYP })
    .setIssuer(o.issuer)
    .setSubject(o.subject)
    .setAudience(o.audience as string | string[])
    .setIssuedAt(o.now)
    .setNotBefore(o.now)
    .setExpirationTime(o.now + o.ttlSeconds)
    .setJti(o.jti ?? randomUUID())
    .sign(o.privateKey);
}

// ------------------------------------------------------------------ jose: JWKS remota

export interface RemoteJwksOptions {
  readonly jwksUri: string;
  readonly issuer: string;
  readonly audience: string;
  /** Default `["ES256", "EdDSA"]`. Nunca simétricos ni `none`. */
  readonly algorithms?: readonly string[];
  readonly leewaySeconds?: number;
  /** Vida de la caché del JWKS (default 10 min) y cooldown entre refetch (default 30 s). */
  readonly cacheMaxAgeMs?: number;
  readonly cooldownMs?: number;
  readonly timeoutMs?: number;
  /** Solo para pruebas locales: permite `http:`. */
  readonly allowInsecureHttp?: boolean;
}

function mapJoseError(e: unknown): GuardianError {
  if (e instanceof joseErrors.JWTExpired) return new GuardianError("EXPIRED", { cause: e });
  if (e instanceof joseErrors.JWKSNoMatchingKey)
    return new GuardianError("UNKNOWN_KID", { cause: e });
  if (e instanceof joseErrors.JWKSTimeout)
    return new GuardianError("JWKS_UNAVAILABLE", { cause: e });
  if (e instanceof joseErrors.JWSSignatureVerificationFailed) {
    return new GuardianError("INVALID_SIGNATURE", { cause: e });
  }
  return new GuardianError("INVALID_TOKEN", { cause: e });
}

/** Verificador con JWKS remota y caché de `jose`. Falla cerrado ante cualquier error. */
export function createRemoteJwksVerifier(
  o: RemoteJwksOptions,
): (token: string) => Promise<VerifiedAccessToken> {
  const url = new URL(o.jwksUri);
  if (url.protocol !== "https:" && !(o.allowInsecureHttp === true && url.protocol === "http:")) {
    fail("INSECURE_JWKS_URI");
  }
  const algorithms = [...(o.algorithms ?? ["ES256", "EdDSA"])];
  if (algorithms.some((a) => !SUPPORTED_ALGS.includes(a))) fail("UNSUPPORTED_ALG");
  const getKey = createRemoteJWKSet(url, {
    cacheMaxAge: o.cacheMaxAgeMs ?? 600_000,
    cooldownDuration: o.cooldownMs ?? 30_000,
    timeoutDuration: o.timeoutMs ?? 5_000,
  });
  return async (token) => {
    try {
      const { payload } = await jwtVerify(token, getKey, {
        issuer: o.issuer,
        audience: o.audience,
        algorithms,
        typ: ACCESS_TOKEN_TYP,
        clockTolerance: o.leewaySeconds ?? 0,
        requiredClaims: [...REQUIRED_CLAIMS],
      });
      const claims = JSON.parse(JSON.stringify(payload)) as JsonObject;
      return { sub: String(payload.sub), jti: String(payload.jti), claims };
    } catch (e) {
      throw mapJoseError(e);
    }
  };
}
