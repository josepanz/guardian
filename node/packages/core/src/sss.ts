// SSS-1: Shamir k-de-n sobre GF(256) y componentes XOR (spec/SSS-1.md).
// Patrón: strategy de reparto (Shamir / XOR) con serialización textual común. La aritmética de
// GF(256) es sin ramas dependientes del secreto (máscaras) para reducir canales laterales (§6).
import { randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, concat, ctEqual, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import { hmacSha256 } from "./hkdf.js";
import { kcv } from "./gkb.js";

const MIN_SECRET = 16;
const MAX_SECRET = 1024;

/** Producto en GF(2^8) con polinomio 0x11B, sin ramas sobre los operandos. */
export function gfMul(a: number, b: number): number {
  let r = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i++) {
    r ^= x & -(y & 1);
    x = ((x << 1) & 0xff) ^ (0x1b & -((x >> 7) & 1));
    y >>= 1;
  }
  return r;
}

/** Inverso `a^254`; el 0 no tiene inverso. */
export function gfInv(a: number): number {
  if (a === 0) return fail("DIVISION_BY_ZERO");
  let r = 1;
  let p = a;
  for (let i = 0; i < 7; i++) {
    p = gfMul(p, p);
    r = gfMul(r, p);
  }
  return r;
}

export function sssChecksum(secret: Uint8Array): Buffer {
  return hmacSha256(secret, utf8("sss1-checksum")).subarray(0, 4);
}

export interface Share {
  readonly index: number;
  /** `sss1.` + b64u(versión ‖ setId ‖ k ‖ n ‖ x ‖ checksum ‖ y). Es secreto: imprimir una vez. */
  readonly share: string;
}

function encodeShare(
  setId: Uint8Array,
  k: number,
  n: number,
  x: number,
  cs: Uint8Array,
  y: Uint8Array,
): string {
  return "sss1." + b64uEncode(concat(Buffer.from([1]), setId, Buffer.from([k, n, x]), cs, y));
}

export interface ParsedShare {
  readonly setId: Buffer;
  readonly k: number;
  readonly n: number;
  readonly x: number;
  readonly checksum: Buffer;
  readonly y: Buffer;
}

export function parseShare(s: unknown): ParsedShare {
  if (typeof s !== "string" || !s.startsWith("sss1.")) return fail("INVALID_SHARE");
  let raw: Buffer;
  try {
    raw = b64uDecode(s.slice(5));
  } catch {
    return fail("INVALID_SHARE");
  }
  if (raw.length < 12 + MIN_SECRET || raw.length > 12 + MAX_SECRET || raw[0] !== 1) {
    return fail("INVALID_SHARE");
  }
  const k = raw[5] ?? 0;
  const n = raw[6] ?? 0;
  const x = raw[7] ?? 0;
  if (k < 2 || n < k || x < 1 || x > n) fail("INVALID_SHARE");
  return {
    setId: raw.subarray(1, 5),
    k,
    n,
    x,
    checksum: raw.subarray(8, 12),
    y: raw.subarray(12),
  };
}

/** División con coeficientes y `setId` inyectados: solo para vectores (no se reexporta). */
export function splitWithRandomness(
  secret: Uint8Array,
  k: number,
  n: number,
  setId: Uint8Array,
  coefficients: Uint8Array,
): { checksum: Buffer; shares: Share[] } {
  if (
    !(Number.isInteger(k) && Number.isInteger(n) && k >= 2 && k <= n && n <= 255) ||
    secret.length < MIN_SECRET ||
    secret.length > MAX_SECRET ||
    setId.length !== 4 ||
    coefficients.length !== secret.length * (k - 1)
  ) {
    return fail("INVALID_PARAMS");
  }
  const cs = sssChecksum(secret);
  const shares: Share[] = [];
  for (let x = 1; x <= n; x++) {
    const y = Buffer.alloc(secret.length);
    for (let j = 0; j < secret.length; j++) {
      let acc = 0;
      for (let c = k - 1; c > 0; c--)
        acc = gfMul(acc ^ (coefficients[j * (k - 1) + c - 1] ?? 0), x);
      y[j] = acc ^ (secret[j] ?? 0);
    }
    shares.push({ index: x, share: encodeShare(setId, k, n, x, cs, y) });
  }
  return { checksum: cs, shares };
}

/** Reparte `secret` en `n` shares, `k` para recuperarlo. Coeficientes y `setId` de CSPRNG. */
export function splitSecret(secret: Uint8Array, k: number, n: number): Share[] {
  const coeffs = randomBytes(secret.length * Math.max(k - 1, 0));
  try {
    return splitWithRandomness(secret, k, n, randomBytes(4), coeffs).shares;
  } finally {
    wipe(coeffs);
  }
}

/** Recombina (§3.3). Devuelve el secreto y su KCV para confirmación del operador. */
export function combineShares(shares: readonly string[]): { secret: Buffer; kcv: string } {
  const ps = shares.map(parseShare);
  const ref = ps[0];
  if (ref === undefined) return fail("INSUFFICIENT_SHARES");
  for (const p of ps) {
    if (
      !p.setId.equals(ref.setId) ||
      p.k !== ref.k ||
      p.n !== ref.n ||
      !p.checksum.equals(ref.checksum) ||
      p.y.length !== ref.y.length
    ) {
      fail("SET_MISMATCH");
    }
  }
  if (new Set(ps.map((p) => p.x)).size !== ps.length) fail("DUPLICATE_INDEX");
  if (ps.length < ref.k) fail("INSUFFICIENT_SHARES");
  const use = [...ps].sort((a, b) => a.x - b.x).slice(0, ref.k);
  const secret = Buffer.alloc(ref.y.length);
  for (let j = 0; j < secret.length; j++) {
    let acc = 0;
    for (const a of use) {
      let num = 1;
      let den = 1;
      for (const b of use) {
        if (b !== a) {
          num = gfMul(num, b.x);
          den = gfMul(den, b.x ^ a.x);
        }
      }
      acc ^= gfMul(a.y[j] ?? 0, gfMul(num, gfInv(den)));
    }
    secret[j] = acc;
  }
  if (!ctEqual(sssChecksum(secret), ref.checksum)) {
    wipe(secret);
    return fail("CHECKSUM_MISMATCH");
  }
  return { secret, kcv: kcv(secret) };
}

// ------------------------------------------------------------------ componentes XOR

export interface Component {
  readonly index: number;
  readonly component: string;
  readonly kcv: string;
}

/** División XOR con componentes aleatorios inyectados (n-1): solo para vectores. */
export function xorSplitWithRandomness(
  root: Uint8Array,
  n: number,
  randomComponents: readonly Uint8Array[],
): { components: Component[]; rootKcv: string } {
  if (
    !Number.isInteger(n) ||
    n < 2 ||
    n > 255 ||
    randomComponents.length !== n - 1 ||
    root.length < MIN_SECRET ||
    root.length > MAX_SECRET ||
    randomComponents.some((c) => c.length !== root.length)
  ) {
    return fail("INVALID_PARAMS");
  }
  const last = Buffer.from(root);
  for (const c of randomComponents)
    for (let i = 0; i < last.length; i++) last[i] = (last[i] ?? 0) ^ (c[i] ?? 0);
  const all = [...randomComponents, last];
  const components = all.map((c, i) => ({
    index: i + 1,
    component: "xor1." + b64uEncode(concat(Buffer.from([1, n, i + 1]), c)),
    kcv: kcv(c),
  }));
  wipe(last);
  return { components, rootKcv: kcv(root) };
}

export function xorSplit(
  root: Uint8Array,
  n: number,
): { components: Component[]; rootKcv: string } {
  const rnd = Array.from({ length: Math.max(n - 1, 0) }, () => randomBytes(root.length));
  try {
    return xorSplitWithRandomness(root, n, rnd);
  } finally {
    rnd.forEach(wipe);
  }
}

export function xorCombine(
  components: readonly string[],
  expectedKcv?: string,
): { root: Buffer; kcv: string } {
  const ps: Array<{ n: number; idx: number; data: Buffer }> = [];
  for (const s of components) {
    if (!s.startsWith("xor1.")) return fail("INVALID_COMPONENT");
    let raw: Buffer;
    try {
      raw = b64uDecode(s.slice(5));
    } catch {
      return fail("INVALID_COMPONENT");
    }
    const n = raw[1] ?? 0;
    const idx = raw[2] ?? 0;
    if (
      raw.length < 3 + MIN_SECRET ||
      raw.length > 3 + MAX_SECRET ||
      raw[0] !== 1 ||
      n < 2 ||
      idx < 1 ||
      idx > n
    ) {
      return fail("INVALID_COMPONENT");
    }
    ps.push({ n, idx, data: raw.subarray(3) });
  }
  const first = ps[0];
  if (first === undefined) return fail("INSUFFICIENT_COMPONENTS");
  if (ps.some((p) => p.n !== first.n || p.data.length !== first.data.length)) fail("SET_MISMATCH");
  if (new Set(ps.map((p) => p.idx)).size !== ps.length) fail("DUPLICATE_INDEX");
  if (ps.length !== first.n) fail("INSUFFICIENT_COMPONENTS");
  const root = Buffer.alloc(first.data.length);
  for (const p of ps)
    for (let i = 0; i < root.length; i++) root[i] = (root[i] ?? 0) ^ (p.data[i] ?? 0);
  const rootKcv = kcv(root);
  if (expectedKcv !== undefined && !ctEqual(rootKcv, expectedKcv.toLowerCase())) {
    wipe(root);
    return fail("KCV_MISMATCH");
  }
  return { root, kcv: rootKcv };
}
