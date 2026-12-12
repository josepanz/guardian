// Prueba de trabajo del captcha (strategy `pow` del motor). No es un algoritmo normativo de
// `spec/`: es una ayuda de servidor sobre SHA-256 estándar, de modo que la criptografía del
// auth-server siga viniendo solo del core. `digest = SHA-256(seed ‖ ":" ‖ nonce)` (UTF-8); vale si
// tiene al menos `bits` bits en cero al inicio. El widget calcula lo mismo con WebCrypto.
import { createHash, randomInt } from "node:crypto";

export const POW_MAX_BITS = 28;

/** Bits en cero al inicio del digest `SHA-256(seed ‖ ":" ‖ nonce)`. */
export function powLeadingZeroBits(seed: string, nonce: string): number {
  const digest = createHash("sha256").update(`${seed}:${nonce}`, "utf8").digest();
  let bits = 0;
  for (const byte of digest) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

/** `true` si `nonce` resuelve el desafío de dificultad `bits` (1..28). Nonce acotado y decimal. */
export function verifyPow(seed: string, nonce: string, bits: number): boolean {
  if (!Number.isInteger(bits) || bits < 1 || bits > POW_MAX_BITS) return false;
  if (!/^[0-9]{1,16}$/.test(nonce)) return false;
  return powLeadingZeroBits(seed, nonce) >= bits;
}

/** Entero uniforme en `[0, max)` con CSPRNG (operandos y posiciones de los desafíos). */
export function randomIntBelow(max: number): number {
  if (!Number.isSafeInteger(max) || max < 1) throw new RangeError("max inválido");
  return randomInt(max);
}
