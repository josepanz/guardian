// HKDF-SHA256 (RFC 5869) implementado sobre HMAC de node:crypto, sin límite de `info` de hkdfSync.
import { createHmac } from "node:crypto";
import { fail } from "./errors.js";

export function hmacSha256(key: Uint8Array, ...msg: Uint8Array[]): Buffer {
  const h = createHmac("sha256", key);
  for (const m of msg) h.update(m);
  return h.digest();
}

export function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Buffer {
  return hmacSha256(salt.length > 0 ? salt : Buffer.alloc(32), ikm);
}

export function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Buffer {
  if (!Number.isInteger(length) || length < 0 || length > 255 * 32) return fail("HKDF_LENGTH");
  const blocks: Buffer[] = [];
  let t: Buffer = Buffer.alloc(0);
  let total = 0;
  for (let i = 1; total < length; i++) {
    t = hmacSha256(prk, t, info, Buffer.from([i]));
    blocks.push(t);
    total += t.length;
  }
  return Buffer.concat(blocks).subarray(0, length);
}
