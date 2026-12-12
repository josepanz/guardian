// SLH-DSA-SHA2-128s (FIPS 205): firma de larga vida (raíz de confianza, releases); spec/PQ-PROFILES §2.
// Firmas de 7856 bytes y firmar es lento: no se usa para tokens.
import { fail } from "./errors.js";
import { pqBackend } from "./pq-backend.js";

export const SLHDSA_128S_SEED_LEN = 48; // skSeed ‖ skPrf ‖ pkSeed
export const SLHDSA_128S_PUBLIC_KEY_LEN = 32;
export const SLHDSA_128S_SECRET_KEY_LEN = 64;
export const SLHDSA_128S_SIGNATURE_LEN = 7856;

export function slhdsa128sKeygen(seed: Uint8Array): {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
} {
  if (seed.length !== SLHDSA_128S_SEED_LEN) return fail("BAD_KEY_LENGTH");
  return pqBackend().slhDsaSha2128s.keygen(seed);
}

/**
 * Firma pura (FIPS 205 §10.2) con contexto opcional. `deterministic` es solo para vectores y no se
 * reexporta desde el índice; la firma de producción es aleatoria (hedged).
 */
export function slhdsa128sSignWith(
  secretKey: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array,
  deterministic: boolean,
): Uint8Array {
  if (secretKey.length !== SLHDSA_128S_SECRET_KEY_LEN) return fail("BAD_KEY_LENGTH");
  if (context.length > 255) return fail("INVALID_CONTEXT");
  return pqBackend().slhDsaSha2128s.sign(
    msg,
    secretKey,
    deterministic ? { context, extraEntropy: false } : { context },
  );
}

export function slhdsa128sSign(
  secretKey: Uint8Array,
  msg: Uint8Array,
  context: Uint8Array = new Uint8Array(0),
): Uint8Array {
  return slhdsa128sSignWith(secretKey, msg, context, false);
}

export function slhdsa128sVerify(
  publicKey: Uint8Array,
  msg: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = new Uint8Array(0),
): boolean {
  if (
    publicKey.length !== SLHDSA_128S_PUBLIC_KEY_LEN ||
    signature.length !== SLHDSA_128S_SIGNATURE_LEN ||
    context.length > 255
  ) {
    return false;
  }
  try {
    return pqBackend().slhDsaSha2128s.verify(signature, msg, publicKey, { context });
  } catch {
    return false;
  }
}
