// Utilidades de bytes y codificación comunes a toda la spec (GKD-1 §2): LP, b64u estricto, b62,
// hex, CRC32 y comparación en tiempo constante. Funciones puras, sin estado.
import { timingSafeEqual } from "node:crypto";
import { fail } from "./errors.js";

export function utf8(s: string): Buffer {
  return Buffer.from(s, "utf8");
}

export function concat(...parts: Uint8Array[]): Buffer {
  return Buffer.concat(parts);
}

export function toHex(b: Uint8Array): string {
  return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("hex");
}

/** Hex estricto: largo par y solo `[0-9a-fA-F]`. */
export function fromHex(s: string): Buffer {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) fail("BAD_ENCODING");
  return Buffer.from(s, "hex");
}

export function b64uEncode(b: Uint8Array): string {
  return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("base64url");
}

/** base64url estricto (GKD-1 §2): sin padding, alfabeto exacto y forma canónica. */
export function b64uDecode(s: string): Buffer {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    return fail("BAD_ENCODING");
  }
  const out = Buffer.from(s, "base64url");
  if (out.toString("base64url") !== s) fail("BAD_ENCODING");
  return out;
}

/** `LP(x)`: uint16 big-endian con el largo en bytes UTF-8, seguido de los bytes. */
export function lp(x: string | Uint8Array): Buffer {
  const b = typeof x === "string" ? utf8(x) : x;
  if (b.length > 0xffff) fail("LP_TOO_LONG");
  const head = Buffer.alloc(2);
  head.writeUInt16BE(b.length, 0);
  return Buffer.concat([head, b]);
}

/** Lee un campo LP en `pos`; devuelve el campo y la posición siguiente. */
export function lpRead(buf: Uint8Array, pos: number): { field: Buffer; next: number } {
  if (pos + 2 > buf.length) return fail("BAD_HEADER");
  const n = (buf[pos] ?? 0) * 256 + (buf[pos + 1] ?? 0);
  if (pos + 2 + n > buf.length) return fail("BAD_HEADER");
  return { field: Buffer.from(buf.subarray(pos + 2, pos + 2 + n)), next: pos + 2 + n };
}

const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/** b62 big-endian de largo fijo; rechaza si el valor no cabe. */
export function b62Encode(data: Uint8Array, width: number): string {
  let n = data.length === 0 ? 0n : BigInt("0x" + toHex(data));
  if (n >= 62n ** BigInt(width)) fail("B62_OVERFLOW");
  const out: string[] = [];
  for (let i = 0; i < width; i++) {
    out.push(B62.charAt(Number(n % 62n)));
    n /= 62n;
  }
  return out.reverse().join("");
}

export function b62ToBigInt(s: string): bigint {
  let n = 0n;
  for (const c of s) {
    const idx = B62.indexOf(c);
    if (idx < 0) fail("BAD_ENCODING");
    n = n * 62n + BigInt(idx);
  }
  return n;
}

/** Entero b62 como `width` bytes big-endian (p. ej. el `secret` de GAK-1 → 32 bytes). */
export function b62ToBytes(s: string, width: number): Buffer {
  const hex = b62ToBigInt(s)
    .toString(16)
    .padStart(width * 2, "0");
  if (hex.length !== width * 2) fail("B62_OVERFLOW");
  return Buffer.from(hex, "hex");
}

/** Comparación en tiempo constante (el largo distinto responde `false` sin comparar bytes). */
export function ctEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const x = typeof a === "string" ? utf8(a) : Buffer.from(a.buffer, a.byteOffset, a.byteLength);
  const y = typeof b === "string" ? utf8(b) : Buffer.from(b.buffer, b.byteOffset, b.byteLength);
  if (x.length !== y.length) return false;
  return timingSafeEqual(x, y);
}

/** Borrado best-effort de material sensible. */
export function wipe(b: Uint8Array): void {
  b.fill(0);
}

/** Categoría Unicode `Cc` (caracteres de control). */
export function hasControl(s: string): boolean {
  return /\p{Cc}/u.test(s);
}

const CRC_TABLE: Uint32Array = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** CRC32 IEEE 802.3 (zlib). Solo detector de typos; nunca un control de seguridad. */
export function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (const byte of data) c = (CRC_TABLE[(c ^ byte) & 0xff] ?? 0) ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function u32be(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}

export function isInt(x: unknown): x is number {
  return typeof x === "number" && Number.isSafeInteger(x);
}
