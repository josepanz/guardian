// X25519 (RFC 7748) sobre node:crypto con claves crudas de 32 bytes. Lo usa X-Wing.
import { createPrivateKey, createPublicKey, diffieHellman, type KeyObject } from "node:crypto";
import { fail } from "./errors.js";
import { wipe } from "./bytes.js";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function privateKey(sk: Uint8Array): KeyObject {
  if (sk.length !== 32) return fail("BAD_KEY_LENGTH");
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, sk]),
    format: "der",
    type: "pkcs8",
  });
}

function publicKey(pk: Uint8Array): KeyObject {
  if (pk.length !== 32) return fail("BAD_KEY_LENGTH");
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, pk]),
    format: "der",
    type: "spki",
  });
}

/** Clave pública X25519 (u-coordenada) a partir de la privada. */
export function x25519PublicKey(sk: Uint8Array): Buffer {
  const der = createPublicKey(privateKey(sk)).export({ format: "der", type: "spki" });
  return Buffer.from(der.subarray(der.length - 32));
}

/** Secreto compartido; un punto de orden bajo (resultado todo ceros) lo rechaza OpenSSL. */
export function x25519Dh(sk: Uint8Array, pk: Uint8Array): Buffer {
  const priv = privateKey(sk);
  const pub = publicKey(pk);
  let out: Buffer;
  try {
    out = diffieHellman({ privateKey: priv, publicKey: pub });
  } catch {
    return fail("DECRYPT_FAILED"); // OpenSSL rechaza los puntos de orden bajo
  }
  if (out.every((b) => b === 0)) {
    wipe(out);
    return fail("DECRYPT_FAILED");
  }
  return out;
}
