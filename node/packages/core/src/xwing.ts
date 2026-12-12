// X-Wing KEM (draft-connolly-cfrg-xwing-kem-11): X25519 + ML-KEM-768 con el combinador publicado.
// No se inventa nada: es la construcción del draft, verificada con sus vectores (spec/vectors/pq/xwing.json).
import { createHash, randomBytes } from "node:crypto";
import { concat, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import { pqBackend } from "./pq-backend.js";
import { x25519Dh, x25519PublicKey } from "./x25519.js";

export const XWING_SEED_LEN = 32;
export const XWING_PUBLIC_KEY_LEN = 1216;
export const XWING_CIPHERTEXT_LEN = 1120;
export const XWING_ESEED_LEN = 64;
const ML_KEM_768_EK = 1184;
const ML_KEM_768_CT = 1088;

/** XWingLabel = "\./" "/^\" (6 bytes ASCII, `5c2e2f2f5e5c`). */
const LABEL = Buffer.from("5c2e2f2f5e5c", "hex");

interface Expanded {
  readonly dkM: Uint8Array;
  readonly skX: Buffer;
  readonly pkM: Uint8Array;
  readonly pkX: Buffer;
}

function expand(seed: Uint8Array): Expanded {
  if (seed.length !== XWING_SEED_LEN) return fail("BAD_KEY_LENGTH");
  const ex = createHash("shake256", { outputLength: 96 }).update(seed).digest();
  try {
    const { publicKey, secretKey } = pqBackend().mlKem768.keygen(ex.subarray(0, 64));
    const skX = Buffer.from(ex.subarray(64, 96));
    return { dkM: secretKey, skX, pkM: publicKey, pkX: x25519PublicKey(skX) };
  } finally {
    wipe(ex);
  }
}

function combiner(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Buffer {
  return createHash("sha3-256")
    .update(concat(ssM, ssX, ctX, pkX, LABEL))
    .digest();
}

/** Clave pública (1216 bytes) a partir de la semilla de 32 bytes. */
export function xwingPublicKey(seed: Uint8Array): Buffer {
  const e = expand(seed);
  try {
    return concat(e.pkM, e.pkX);
  } finally {
    wipe(e.dkM);
    wipe(e.skX);
  }
}

/** Encapsulación con `eseed` de 64 bytes inyectada: solo para vectores (no se reexporta). */
export function xwingEncapsulateDerand(
  pk: Uint8Array,
  eseed: Uint8Array,
): { readonly ss: Buffer; readonly ct: Buffer } {
  if (pk.length !== XWING_PUBLIC_KEY_LEN) return fail("BAD_KEY_LENGTH");
  if (eseed.length !== XWING_ESEED_LEN) return fail("BAD_SEED_LENGTH");
  const pkM = pk.subarray(0, ML_KEM_768_EK);
  const pkX = pk.subarray(ML_KEM_768_EK);
  const ekX = eseed.subarray(32, 64);
  const ctX = x25519PublicKey(ekX);
  const ssX = x25519Dh(ekX, pkX);
  const m = pqBackend().mlKem768.encapsulate(pkM, eseed.subarray(0, 32));
  const ss = combiner(m.sharedSecret, ssX, ctX, pkX);
  wipe(ssX);
  wipe(m.sharedSecret);
  return { ss, ct: concat(m.cipherText, ctX) };
}

/** Encapsula con 64 bytes de CSPRNG. */
export function xwingEncapsulate(pk: Uint8Array): { readonly ss: Buffer; readonly ct: Buffer } {
  const eseed = randomBytes(XWING_ESEED_LEN);
  try {
    return xwingEncapsulateDerand(pk, eseed);
  } finally {
    wipe(eseed);
  }
}

export function xwingDecapsulate(ct: Uint8Array, seed: Uint8Array): Buffer {
  if (ct.length !== XWING_CIPHERTEXT_LEN) return fail("BAD_CIPHERTEXT_LENGTH");
  const e = expand(seed);
  try {
    const ctM = ct.subarray(0, ML_KEM_768_CT);
    const ctX = ct.subarray(ML_KEM_768_CT);
    const ssM = pqBackend().mlKem768.decapsulate(ctM, e.dkM);
    const ssX = x25519Dh(e.skX, ctX);
    const ss = combiner(ssM, ssX, ctX, e.pkX);
    wipe(ssM);
    wipe(ssX);
    return ss;
  } finally {
    wipe(e.dkM);
    wipe(e.skX);
  }
}
