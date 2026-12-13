// Generación y reconstrucción del material de claves de firma. Patrón: strategy por algoritmo
// (ES256 y RS256) detrás de una misma interfaz. Reutiliza el core: `p256PrivateKeyFromScalar`
// para P-256 y `jwkThumbprint` (RFC 7638) para el `kid`. Lo único propio es RS256, que el core
// no cubre: el bloque GKB-1 guarda `p ‖ q` (alg `raw`, 256 bytes) y el resto de los parámetros
// CRT se recalcula al desenvolver, porque el PKCS#8 de RSA-2048 (~1,2 KB) excede el máximo de
// 1024 bytes del alg `raw`.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from "node:crypto";
import {
  b64uDecode,
  b64uEncode,
  akpJwkFromSeed,
  akpThumbprint,
  jwkThumbprint,
  mldsa65GenerateSeed,
  p256PrivateKeyFromScalar,
  wipe,
  type GkbAlg,
} from "@josepanz/guardian-core";
import type { SigningAlgorithm } from "../../core/config";

/** Algoritmos de clave de firma: los clásicos de `SIGNING_ALG` y ML-DSA-65 (familia PQ). */
export type KeyAlgorithm = SigningAlgorithm | "ML-DSA-65";
/** Familia de claves: una activa (y una pendiente) por familia. `hybrid` usa las dos. */
export type KeyFamily = "classic" | "pq";

export function familyOf(alg: KeyAlgorithm): KeyFamily {
  return alg === "ML-DSA-65" ? "pq" : "classic";
}

export interface PublicSigningJwk {
  readonly kty: string;
  readonly kid: string;
  readonly use: "sig";
  readonly alg: KeyAlgorithm;
  readonly [member: string]: string;
}

export interface GeneratedKey {
  readonly kid: string;
  readonly alg: KeyAlgorithm;
  readonly publicJwk: PublicSigningJwk;
  /** Material a envolver en GKB-1. El llamador lo borra tras envolverlo. */
  readonly material: Buffer;
  readonly gkbAlg: GkbAlg;
}

const RSA_BITS = 2048;
const RSA_E = 65537n;

function bytesToBig(b: Uint8Array): bigint {
  return b.length === 0 ? 0n : BigInt(`0x${Buffer.from(b).toString("hex")}`);
}

function bigToB64u(n: bigint): string {
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  return b64uEncode(Buffer.from(hex, "hex"));
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function modInverse(a: bigint, m: bigint): bigint {
  let [oldR, r] = [a % m, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error("NOT_INVERTIBLE");
  return ((oldS % m) + m) % m;
}

function gcd(a: bigint, b: bigint): bigint {
  return b === 0n ? a : gcd(b, a % b);
}

/** RFC 7638 para RSA: el core cubre EC y OKP, no RSA. */
function rsaThumbprint(n: string, e: string): string {
  const canonical = JSON.stringify({ e, kty: "RSA", n });
  return b64uEncode(createHash("sha256").update(canonical).digest());
}

function generateEs256(): GeneratedKey {
  for (let i = 0; i < 8; i++) {
    const scalar = randomBytes(32);
    try {
      const priv = p256PrivateKeyFromScalar(scalar);
      const jwk = createPublicKey(priv).export({ format: "jwk" });
      const kid = jwkThumbprint(jwk).thumbprint;
      const x = jwk.x;
      const y = jwk.y;
      if (x === undefined || y === undefined) throw new Error("JWK_INCOMPLETE");
      return {
        kid,
        alg: "ES256",
        gkbAlg: "ec-p256",
        material: scalar,
        publicJwk: { kty: "EC", crv: "P-256", x, y, kid, use: "sig", alg: "ES256" },
      };
    } catch {
      wipe(scalar); // escalar fuera de rango: se descarta y se reintenta
    }
  }
  throw new Error("KEYGEN_FAILED");
}

function generateRs256(): GeneratedKey {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
  const jwk = privateKey.export({ format: "jwk" });
  const { n, e, p, q } = jwk;
  if (n === undefined || e === undefined || p === undefined || q === undefined) {
    throw new Error("JWK_INCOMPLETE");
  }
  const kid = rsaThumbprint(n, e);
  const material = Buffer.concat([b64uDecode(p), b64uDecode(q)]);
  return {
    kid,
    alg: "RS256",
    gkbAlg: "raw",
    material,
    publicJwk: { kty: "RSA", n, e, kid, use: "sig", alg: "RS256" },
  };
}

/** ML-DSA-65: el bloque GKB-1 guarda la semilla de 32 bytes (spec/PQ-PROFILES §7), alg `raw`. */
function generateMldsa65(): GeneratedKey {
  const seed = mldsa65GenerateSeed();
  const probe = akpJwkFromSeed(seed, "", false);
  const kid = akpThumbprint(probe);
  return {
    kid,
    alg: "ML-DSA-65",
    gkbAlg: "raw",
    material: seed,
    publicJwk: { kty: "AKP", alg: "ML-DSA-65", kid, use: "sig", pub: probe.pub },
  };
}

export function generateSigningKey(alg: KeyAlgorithm): GeneratedKey {
  if (alg === "ML-DSA-65") return generateMldsa65();
  return alg === "ES256" ? generateEs256() : generateRs256();
}

/** Reconstruye el `KeyObject` privado a partir del material desenvuelto de GKB-1. */
export function privateKeyFromMaterial(alg: SigningAlgorithm, material: Uint8Array): KeyObject {
  if (alg === "ES256") return p256PrivateKeyFromScalar(material);
  const half = material.length / 2;
  if (!Number.isInteger(half) || half < 64) throw new Error("INVALID_KEY_LENGTH");
  const p = bytesToBig(material.subarray(0, half));
  const q = bytesToBig(material.subarray(half));
  const n = p * q;
  const lambda = ((p - 1n) * (q - 1n)) / gcd(p - 1n, q - 1n);
  const d = modInverse(RSA_E, lambda);
  const params = {
    kty: "RSA",
    n: bigToB64u(n),
    e: bigToB64u(RSA_E),
    d: bigToB64u(d),
    p: bigToB64u(p),
    q: bigToB64u(q),
    dp: bigToB64u(d % (p - 1n)),
    dq: bigToB64u(d % (q - 1n)),
    qi: bigToB64u(modInverse(q, p)),
  };
  // Sanidad: el módulo reconstruido debe ser consistente con e/d (m^(e·d) = m).
  if (modPow(modPow(2n, RSA_E, n), d, n) !== 2n) throw new Error("INVALID_KEY_MATERIAL");
  return createPrivateKey({ key: params, format: "jwk" });
}
