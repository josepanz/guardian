// Backend post-cuántico (spec/PQ-PROFILES §10). Patrón: strategy con detección en runtime.
// Por qué: node:crypto trae ML-KEM/ML-DSA nativos solo desde Node 24.7 (OpenSSL >= 3.5); en Node 22
// se usa @noble/post-quantum, cargado de forma perezosa con `require(esm)` (sin flag desde 22.12).
import * as nodeCrypto from "node:crypto";
import { createRequire } from "node:module";
import type * as MlDsaMod from "@noble/post-quantum/ml-dsa.js";
import type * as MlKemMod from "@noble/post-quantum/ml-kem.js";
import type * as SlhDsaMod from "@noble/post-quantum/slh-dsa.js";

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
  // `require` devuelve `any`; los módulos son los tipados arriba y su forma la fija la versión pineada.
  const req = createRequire(import.meta.url);
  const kem = req("@noble/post-quantum/ml-kem.js") as typeof MlKemMod;
  const dsa = req("@noble/post-quantum/ml-dsa.js") as typeof MlDsaMod;
  const slh = req("@noble/post-quantum/slh-dsa.js") as typeof SlhDsaMod;
  noble = {
    mlKem768: kem.ml_kem768,
    mlKem1024: kem.ml_kem1024,
    mlDsa65: dsa.ml_dsa65,
    slhDsaSha2128s: slh.slh_dsa_sha2_128s,
  };
  return noble;
}
