// ML-KEM (FIPS 203) sobre el backend PQ. Solo ML-KEM-768 (lo usa X-Wing) y ML-KEM-1024 (perfil `pq`).
// Las variantes con aleatoriedad inyectada (`*Derand`) son solo para vectores y no se reexportan.
import { fail, GuardianError } from "./errors.js";
import { pqBackend } from "./pq-backend.js";

export type MlKemParam = "ML-KEM-768" | "ML-KEM-1024";

function impl(param: string) {
  const b = pqBackend();
  if (param === "ML-KEM-768") return b.mlKem768;
  if (param === "ML-KEM-1024") return b.mlKem1024;
  return fail("UNKNOWN_PARAMETER_SET");
}

/** Semilla `d ‖ z` de 64 bytes. */
export function mlkemKeygen(
  param: string,
  seed: Uint8Array,
): { readonly ek: Uint8Array; readonly dk: Uint8Array } {
  const k = impl(param);
  if (seed.length !== 64) return fail("BAD_KEY_LENGTH");
  const { publicKey, secretKey } = k.keygen(seed);
  return { ek: publicKey, dk: secretKey };
}

export function mlkemEncapsDerand(
  param: string,
  ek: Uint8Array,
  m: Uint8Array,
): { readonly c: Uint8Array; readonly k: Uint8Array } {
  const k = impl(param);
  if (m.length !== 32) return fail("BAD_SEED_LENGTH");
  try {
    const r = k.encapsulate(ek, m);
    return { c: r.cipherText, k: r.sharedSecret };
  } catch (cause) {
    throw new GuardianError("BAD_KEY", { cause });
  }
}

export function mlkemEncaps(
  param: string,
  ek: Uint8Array,
): { readonly c: Uint8Array; readonly k: Uint8Array } {
  const k = impl(param);
  try {
    const r = k.encapsulate(ek);
    return { c: r.cipherText, k: r.sharedSecret };
  } catch (cause) {
    throw new GuardianError("BAD_KEY", { cause });
  }
}

export function mlkemDecaps(param: string, dk: Uint8Array, c: Uint8Array): Uint8Array {
  const k = impl(param);
  try {
    return k.decapsulate(c, dk);
  } catch (cause) {
    throw new GuardianError("BAD_CIPHERTEXT", { cause });
  }
}
