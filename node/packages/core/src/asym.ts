// Utilidades de claves asimétricas (ES256 / Ed25519) sobre node:crypto. Los KeyObject se crean
// de forma perezosa y un fallo de importación se trata como firma inválida (nunca excepción cruda).
import {
  createECDH,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { b64uEncode } from "./bytes.js";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function ed25519PublicKeyFromRaw(raw: Uint8Array): KeyObject {
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: b64uEncode(raw) },
    format: "jwk",
  });
}

export function ed25519PrivateKeyFromSeed(seed: Uint8Array): KeyObject {
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

export function p256PublicKeyFromXY(x: Uint8Array, y: Uint8Array): KeyObject {
  return createPublicKey({
    key: { kty: "EC", crv: "P-256", x: b64uEncode(x), y: b64uEncode(y) },
    format: "jwk",
  });
}

export function p256PrivateKeyFromScalar(scalar: Uint8Array): KeyObject {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(scalar);
  const pub = ecdh.getPublicKey();
  return createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      d: b64uEncode(scalar),
      x: b64uEncode(pub.subarray(1, 33)),
      y: b64uEncode(pub.subarray(33, 65)),
    },
    format: "jwk",
  });
}

/** ES256 en formato JWS: `r ‖ s` de 64 bytes. */
export function es256Sign(privateKey: KeyObject, msg: Uint8Array): Buffer {
  return cryptoSign("sha256", msg, { key: privateKey, dsaEncoding: "ieee-p1363" });
}

export function es256Verify(publicKey: KeyObject, msg: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  try {
    return cryptoVerify("sha256", msg, { key: publicKey, dsaEncoding: "ieee-p1363" }, sig);
  } catch {
    return false;
  }
}

export function ed25519Sign(privateKey: KeyObject, msg: Uint8Array): Buffer {
  return cryptoSign(null, msg, privateKey);
}

export function ed25519Verify(publicKey: KeyObject, msg: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  try {
    return cryptoVerify(null, msg, publicKey, sig);
  } catch {
    return false;
  }
}
