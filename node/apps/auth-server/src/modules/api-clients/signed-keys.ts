// Claves públicas GAK-1A (ES256, Ed25519, ML-DSA-65) como clave de verificación GRS-1. Patrón:
// adapter JWK -> `GrsVerifyKey` del core. Toda la criptografía (importar la clave, validar que el
// punto está en la curva, longitudes de ML-DSA) la hace el core; acá solo se mapea. Una JWK con
// parte privada se rechaza: el servidor nunca debe recibir ni guardar una clave privada.
import {
  GuardianError,
  b64uDecode,
  ed25519PublicKeyFromRaw,
  importAkpJwk,
  p256PublicKeyFromXY,
  type GrsVerifyKey,
} from "@josepanz/guardian-core";

export type PublicKeyAlg = "ES256" | "EdDSA" | "ML-DSA-65";

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

function members(jwk: unknown): Record<string, string> {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
    throw new GuardianError("UNSUPPORTED_KEY");
  }
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(jwk)) {
    if (PRIVATE_MEMBERS.includes(name)) throw new GuardianError("PRIVATE_KEY_PRESENT");
    if (typeof value === "string") out[name] = value;
  }
  return out;
}

function coordinate(value: string | undefined, bytes: number): Buffer {
  if (value === undefined) throw new GuardianError("BAD_KEY");
  const raw = b64uDecode(value);
  if (raw.length !== bytes) throw new GuardianError("BAD_KEY_LENGTH");
  return raw;
}

/** Valida la JWK pública y devuelve su algoritmo y la clave de verificación para GRS-1. */
export function parsePublicJwk(jwk: unknown): { alg: PublicKeyAlg; key: GrsVerifyKey } {
  const m = members(jwk);
  if (m.kty === "EC" && m.crv === "P-256") {
    const x = coordinate(m.x, 32);
    const y = coordinate(m.y, 32);
    p256PublicKeyFromXY(x, y); // lanza si el punto no está en la curva
    return { alg: "ES256", key: { alg: "es256", x, y } };
  }
  if (m.kty === "OKP" && m.crv === "Ed25519") {
    const x = coordinate(m.x, 32);
    ed25519PublicKeyFromRaw(x);
    return { alg: "EdDSA", key: { alg: "ed25519", publicKey: x } };
  }
  if (m.kty === "AKP") {
    return { alg: "ML-DSA-65", key: { alg: "mldsa65", publicKey: importAkpJwk(m).publicKey } };
  }
  throw new GuardianError("UNSUPPORTED_KEY");
}

/** Solo los miembros públicos, listos para guardar. */
export function sanitizePublicJwk(jwk: unknown): Record<string, string> {
  return members(jwk);
}
