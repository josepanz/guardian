// ML-DSA-65 (FIPS 204) y claves JWK `AKP` (spec/PQ-PROFILES §7, §9). Patrón: fachada sobre el backend PQ.
// Las firmas ML-DSA son aleatorias (hedged) por defecto: nunca se comparan bytes de una firma de
// producción; solo la variante determinista (`deterministic: true`, vectores) se compara byte a byte.
import { createHash, randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, ctEqual, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import { pqBackend } from "./pq-backend.js";

export const MLDSA65_SEED_LEN = 32;
export const MLDSA65_PUBLIC_KEY_LEN = 1952;
export const MLDSA65_SECRET_KEY_LEN = 4032;
export const MLDSA65_SIGNATURE_LEN = 3309;

export interface MlDsaKeyPair {
  readonly publicKey: Uint8Array;
  /** Clave expandida de 4032 bytes (derivada de la semilla). Borrar con `wipe`. */
  readonly secretKey: Uint8Array;
}

export function mldsa65KeyPairFromSeed(seed: Uint8Array): MlDsaKeyPair {
  if (seed.length !== MLDSA65_SEED_LEN) return fail("BAD_KEY_LENGTH");
  return pqBackend().mlDsa65.keygen(seed);
}

/** Semilla nueva de CSPRNG (la "clave privada" de guardian y del JWK AKP). */
export function mldsa65GenerateSeed(): Buffer {
  return randomBytes(MLDSA65_SEED_LEN);
}

const NO_CONTEXT = new Uint8Array(0);

/**
 * Firma con la clave expandida. `deterministic` (`rnd = 0^32`) es solo para vectores y no se
 * reexporta desde el índice.
 */
export function mldsa65SignWithSecretKey(
  secretKey: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array,
  deterministic: boolean,
): Uint8Array {
  if (secretKey.length !== MLDSA65_SECRET_KEY_LEN) return fail("BAD_KEY_LENGTH");
  if (context.length > 255) return fail("INVALID_CONTEXT");
  return pqBackend().mlDsa65.sign(
    msg,
    secretKey,
    deterministic ? { context, extraEntropy: false } : { context },
  );
}

function signFromSeed(
  seed: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array,
  deterministic: boolean,
): Uint8Array {
  const kp = mldsa65KeyPairFromSeed(seed);
  try {
    return mldsa65SignWithSecretKey(kp.secretKey, msg, context, deterministic);
  } finally {
    wipe(kp.secretKey);
  }
}

/** Firma aleatoria (hedged) a partir de la semilla de 32 bytes, con contexto FIPS 204 opcional. */
export function mldsa65Sign(
  seed: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array = NO_CONTEXT,
): Uint8Array {
  return signFromSeed(seed, msg, context, false);
}

/** Variante determinista: solo para vectores (no se reexporta). */
export function mldsa65SignDeterministic(
  seed: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array = NO_CONTEXT,
): Uint8Array {
  return signFromSeed(seed, msg, context, true);
}

/** Verificación: largos o claves inválidos devuelven `false`, nunca una excepción cruda. */
export function mldsa65Verify(
  publicKey: Uint8Array,
  msg: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = NO_CONTEXT,
): boolean {
  if (
    publicKey.length !== MLDSA65_PUBLIC_KEY_LEN ||
    signature.length !== MLDSA65_SIGNATURE_LEN ||
    context.length > 255
  ) {
    return false;
  }
  try {
    return pqBackend().mlDsa65.verify(signature, msg, publicKey, { context });
  } catch {
    return false;
  }
}

// ------------------------------------------------------------------ JWK AKP

export interface AkpJwk {
  readonly kty: "AKP";
  readonly alg: "ML-DSA-65";
  readonly kid?: string;
  readonly use?: "sig";
  readonly pub: string;
  readonly priv?: string;
}

/** Thumbprint RFC 7638: SHA-256 de los miembros requeridos en orden lexicográfico. */
export function akpThumbprint(jwk: { readonly alg: string; readonly pub: string }): string {
  const canon = `{"alg":${JSON.stringify(jwk.alg)},"kty":"AKP","pub":${JSON.stringify(jwk.pub)}}`;
  return b64uEncode(createHash("sha256").update(canon, "utf8").digest());
}

export function akpJwkFromSeed(seed: Uint8Array, kid: string, includePrivate: boolean): AkpJwk {
  const kp = mldsa65KeyPairFromSeed(seed);
  wipe(kp.secretKey);
  const pub = b64uEncode(kp.publicKey);
  const base = { kty: "AKP", alg: "ML-DSA-65", kid, use: "sig", pub } as const;
  return includePrivate ? { ...base, priv: b64uEncode(seed) } : base;
}

export interface ImportedAkp {
  readonly publicKey: Buffer;
  /** Semilla privada si el JWK la trae. */
  readonly seed?: Buffer;
  readonly thumbprint: string;
}

function b64Key(value: unknown): Buffer {
  if (typeof value !== "string") return fail("BAD_KEY");
  try {
    return b64uDecode(value);
  } catch {
    return fail("BAD_KEY");
  }
}

/** Valida un JWK AKP (ML-DSA-65) y devuelve las claves crudas. */
export function importAkpJwk(jwk: unknown): ImportedAkp {
  if (typeof jwk !== "object" || jwk === null || Reflect.get(jwk, "kty") !== "AKP") {
    return fail("UNSUPPORTED_KEY");
  }
  if (Reflect.get(jwk, "alg") !== "ML-DSA-65") return fail("UNSUPPORTED_ALG");
  const pubText: unknown = Reflect.get(jwk, "pub");
  const publicKey = b64Key(pubText);
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_LEN) fail("BAD_KEY_LENGTH");
  const thumbprint = akpThumbprint({ alg: "ML-DSA-65", pub: String(pubText) });
  if (!Object.hasOwn(jwk, "priv")) return { publicKey, thumbprint };
  const seed = b64Key(Reflect.get(jwk, "priv"));
  if (seed.length !== MLDSA65_SEED_LEN) fail("BAD_KEY_LENGTH");
  const kp = mldsa65KeyPairFromSeed(seed);
  wipe(kp.secretKey);
  if (!ctEqual(kp.publicKey, publicKey)) {
    wipe(seed);
    fail("KEY_MISMATCH");
  }
  return { publicKey, seed, thumbprint };
}
