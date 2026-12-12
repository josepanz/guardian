// Primitivas de OAuth 2.1 sobre estándares: PKCE S256 (RFC 7636), secreto de cliente `gcs1_`
// (HMAC con clave, WORKPLAN §3), firma y verificación genérica de JWT con JWK (private_key_jwt,
// jwt-bearer, token exchange, id_token). Patrón: funciones puras sobre `node:crypto`/`jose`;
// el servidor no toca criptografía propia: todo pasa por acá.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { SignJWT } from "jose";
import type { KeyObject } from "node:crypto";
import { b64uDecode, b64uEncode, ctEqual, lp, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";
import { isJsonObject, parseStrictJsonBytes, type JsonObject } from "./json.js";
import { verifySignature, type PublicJwk } from "./jwt.js";

/** SHA-256 en base64url sin padding (ath de DPoP, code_challenge). */
export function sha256B64u(input: string): string {
  return b64uEncode(createHash("sha256").update(input, "utf8").digest());
}

/** Token opaco aleatorio (CSPRNG) en base64url: ids de interacción, códigos de autorización. */
export function randomToken(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 16 || bytes > 128) return fail("INVALID_PARAMS");
  return b64uEncode(randomBytes(bytes));
}

/** UUID v4 aleatorio (CSPRNG): ids de familia de refresh y `jti`. */
export function randomUuid(): string {
  return randomUUID();
}

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

/** `code_challenge = b64u(SHA-256(code_verifier))` (RFC 7636 §4.2). */
export function pkceS256Challenge(verifier: string): string {
  if (!PKCE_VERIFIER_RE.test(verifier)) return fail("INVALID_CODE_VERIFIER");
  return sha256B64u(verifier);
}

/** Forma válida de un `code_challenge` S256 (43 caracteres base64url). */
export function isValidPkceChallenge(challenge: string): boolean {
  return PKCE_CHALLENGE_RE.test(challenge);
}

/** Verifica el `code_verifier` contra el challenge en tiempo constante; nunca lanza. */
export function pkceS256Verify(verifier: string, challenge: string): boolean {
  if (!PKCE_VERIFIER_RE.test(verifier) || !PKCE_CHALLENGE_RE.test(challenge)) return false;
  return ctEqual(sha256B64u(verifier), challenge);
}

export const CLIENT_SECRET_PREFIX = "gcs1_";

/** Secreto de cliente: `gcs1_` + b64u(32 bytes CSPRNG). Se muestra una sola vez. */
export function generateClientSecret(): string {
  return CLIENT_SECRET_PREFIX + b64uEncode(randomBytes(32));
}

/** `true` si tiene el formato `gcs1_<43 caracteres b64u>` (descarta basura sin tocar la DB). */
export function isClientSecretFormat(secret: string): boolean {
  if (!secret.startsWith(CLIENT_SECRET_PREFIX)) return false;
  try {
    return b64uDecode(secret.slice(CLIENT_SECRET_PREFIX.length)).length === 32;
  } catch {
    return false;
  }
}

/** `b64u(HMAC-SHA256(SK("apikey-lookup", v, []), secret))`: lo único que se guarda del secreto. */
export function clientSecretHash(
  ring: KeyDeriver,
  version: number,
  secret: string,
  operation: "issue" | "validate" = "validate",
): string {
  const key = ring.derive("apikey-lookup", version, [], operation);
  try {
    return b64uEncode(hmacSha256(key, lp(secret)));
  } finally {
    wipe(key);
  }
}

/** Compara el hash esperado con el de un secreto presentado, en tiempo constante. */
export function clientSecretMatches(
  ring: KeyDeriver,
  version: number,
  secret: string,
  expectedHash: string,
): boolean {
  if (!isClientSecretFormat(secret)) return false;
  return ctEqual(clientSecretHash(ring, version, secret), expectedHash);
}

export interface VerifiedJwt {
  readonly header: JsonObject;
  readonly payload: JsonObject;
}

export interface VerifyJwtOptions {
  /** Algoritmos aceptados; el `alg` real sale de la clave y el header solo se compara. */
  readonly algorithms: readonly string[];
  /** `typ` exigido (p. ej. `dpop+jwt`); sin valor no se comprueba. */
  readonly typ?: string;
}

/**
 * Verifica la firma de un JWT con un conjunto de JWK públicas (sin validar claims: lo hace el
 * llamador, que conoce `iss`/`aud`/`exp`). Rechaza `crit`, `none`, simétricos y `alg` distinto del
 * de la clave. Con `kid` en el header elige por `kid`; sin él, solo si hay una única clave.
 */
export function verifyJwtWithJwks(
  token: string,
  jwks: readonly PublicJwk[],
  opts: VerifyJwtOptions,
): VerifiedJwt {
  const parts = token.split(".");
  const [h, p, s] = parts;
  if (parts.length !== 3 || h === undefined || p === undefined || s === undefined) {
    return fail("BAD_FORMAT");
  }
  let header: unknown;
  let payload: unknown;
  let sig: Buffer;
  try {
    header = parseStrictJsonBytes(b64uDecode(h));
    payload = parseStrictJsonBytes(b64uDecode(p));
    sig = b64uDecode(s);
  } catch {
    return fail("BAD_FORMAT");
  }
  if (!isJsonObject(header) || !isJsonObject(payload)) return fail("BAD_FORMAT");
  if (Object.hasOwn(header, "crit")) fail("UNSUPPORTED_CRIT");
  const candidates =
    typeof header.kid === "string"
      ? jwks.filter((k) => k.kid === header.kid)
      : jwks.length === 1
        ? [...jwks]
        : [];
  const key = candidates[0];
  if (key === undefined) return fail("UNKNOWN_KID");
  if (!opts.algorithms.includes(key.alg) || header.alg !== key.alg) fail("ALG_MISMATCH");
  if (opts.typ !== undefined && header.typ !== opts.typ) fail("BAD_TYP");
  if (!verifySignature(key, utf8(`${h}.${p}`), sig)) fail("INVALID_SIGNATURE");
  return { header, payload };
}

export interface SignJwtOptions {
  readonly privateKey: KeyObject;
  readonly alg: "ES256" | "RS256" | "EdDSA";
  readonly kid: string;
  /** `typ` del header (p. ej. `JWT` para id_token). */
  readonly typ: string;
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Firma un JWT con claims ya completos (`iss`, `aud`, `iat`, `exp`… los arma el llamador). */
export async function signJwt(o: SignJwtOptions): Promise<string> {
  return new SignJWT({ ...o.claims })
    .setProtectedHeader({ alg: o.alg, kid: o.kid, typ: o.typ })
    .sign(o.privateKey);
}
