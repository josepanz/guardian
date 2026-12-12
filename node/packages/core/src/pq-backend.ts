// Backend post-cuántico (spec/PQ-PROFILES §10). Patrón: strategy con detección en runtime.
// Por qué: node:crypto trae ML-KEM/ML-DSA nativos solo desde Node 24.7 (OpenSSL >= 3.5); en Node 22
// se usa @noble/post-quantum, cargado de forma perezosa con `require(esm)` para que el core
// siga importándose en Node 18 (solo falla, con PQ_UNAVAILABLE, quien use PQ ahí).
import * as nodeCrypto from "node:crypto";
import { createRequire } from "node:module";
import type * as MlDsaMod from "@noble/post-quantum/ml-dsa.js";
import type * as MlKemMod from "@noble/post-quantum/ml-kem.js";
import type * as SlhDsaMod from "@noble/post-quantum/slh-dsa.js";
import { GuardianError } from "./errors.js";

export interface NativePqSupport {
  readonly mlKem: boolean;
  readonly mlDsa: boolean;
}

function probe(type: string): boolean {
  const gen: unknown = Reflect.get(nodeCrypto, "generateKeyPairSync");
  if (typeof gen !== "function") return false;
  try {
    Reflect.apply(gen, nodeCrypto, [type]);
    return true;
  } catch {
    return false;
  }
}

let nativeCache: NativePqSupport | undefined;

/**
 * ¿`node:crypto` expone ML-KEM / ML-DSA? (Node >= 24.7). Informativo: los bytes de guardian no
 * dependen del backend, y las operaciones con semilla o aleatoriedad inyectada (vectores, JWK AKP)
 * siguen yendo por noble. En Node 22.16 devuelve `false` en ambos.
 */
export function detectNativePq(): NativePqSupport {
  nativeCache ??= {
    mlKem: probe("ml-kem-768") && probe("ml-kem-1024"),
    mlDsa: probe("ml-dsa-65"),
  };
  return nativeCache;
}

export interface NobleBackend {
  readonly mlKem768: typeof MlKemMod.ml_kem768;
  readonly mlKem1024: typeof MlKemMod.ml_kem1024;
  readonly mlDsa65: typeof MlDsaMod.ml_dsa65;
  readonly slhDsaSha2128s: typeof SlhDsaMod.slh_dsa_sha2_128s;
}

let noble: NobleBackend | undefined;

/** Carga perezosa de @noble/post-quantum (fallback y backend de referencia). */
export function pqBackend(): NobleBackend {
  if (noble !== undefined) return noble;
  try {
    const req = createRequire(import.meta.url);
    const kem: typeof MlKemMod = req("@noble/post-quantum/ml-kem.js");
    const dsa: typeof MlDsaMod = req("@noble/post-quantum/ml-dsa.js");
    const slh: typeof SlhDsaMod = req("@noble/post-quantum/slh-dsa.js");
    noble = {
      mlKem768: kem.ml_kem768,
      mlKem1024: kem.ml_kem1024,
      mlDsa65: dsa.ml_dsa65,
      slhDsaSha2128s: slh.slh_dsa_sha2_128s,
    };
    return noble;
  } catch (cause) {
    throw new GuardianError("PQ_UNAVAILABLE", { cause });
  }
}
