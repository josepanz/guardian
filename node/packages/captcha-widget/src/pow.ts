// Prueba de trabajo en Web Workers. Mismo cálculo que el servidor (core `verifyPow`):
// digest = SHA-256(seed ‖ ":" ‖ nonce) con al menos `bits` bits en cero al inicio. El hash lo hace
// WebCrypto (primitiva de la plataforma; el widget no implementa criptografía propia). Cada worker
// recorre los nonces `start, start+N, start+2N…`; gana el primero. Sin `Worker` (jsdom, entornos
// restringidos) se resuelve en el hilo principal cediendo el control cada tanto.
const WORKER_SOURCE = `
self.onmessage = async (e) => {
  const { seed, bits, start, step } = e.data;
  const enc = new TextEncoder();
  for (let n = start; ; n += step) {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(seed + ":" + n)));
    let z = 0;
    for (const b of d) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
    if (z >= bits) { self.postMessage({ nonce: String(n) }); return; }
  }
};
`;

export const POW_MAX_BITS = 28;

export function leadingZeroBits(digest: Uint8Array): number {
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

async function digestOf(seed: string, nonce: number): Promise<Uint8Array> {
  const data = new TextEncoder().encode(`${seed}:${String(nonce)}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export interface PowOptions {
  /** Cantidad de workers (por defecto, la mitad de los núcleos, entre 1 y 4). */
  readonly workers?: number;
  readonly signal?: AbortSignal;
}

/** Resuelve en el hilo principal (respaldo). */
export async function solvePowInline(
  seed: string,
  bits: number,
  signal?: AbortSignal,
): Promise<string> {
  for (let n = 0; ; n++) {
    if (signal?.aborted === true) throw new Error("aborted");
    if (leadingZeroBits(await digestOf(seed, n)) >= bits) return String(n);
    if (n % 500 === 499) await new Promise((r) => setTimeout(r, 0));
  }
}

function solveWithWorkers(
  seed: string,
  bits: number,
  count: number,
  signal?: AbortSignal,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(new Blob([WORKER_SOURCE], { type: "text/javascript" }));
    const workers: Worker[] = [];
    const done = (finish: () => void): void => {
      for (const w of workers) w.terminate();
      URL.revokeObjectURL(url);
      signal?.removeEventListener("abort", onAbort);
      finish();
    };
    const onAbort = (): void => {
      done(() => {
        reject(new Error("aborted"));
      });
    };
    signal?.addEventListener("abort", onAbort);
    for (let i = 0; i < count; i++) {
      const w = new Worker(url);
      w.onmessage = (e: MessageEvent<unknown>): void => {
        const nonce = (e.data as { nonce?: unknown }).nonce;
        if (typeof nonce === "string") {
          done(() => {
            resolve(nonce);
          });
        }
      };
      w.onerror = (): void => {
        done(() => {
          reject(new Error("worker"));
        });
      };
      w.postMessage({ seed, bits, start: i, step: count });
      workers.push(w);
    }
  });
}

/** Devuelve el nonce (decimal) que resuelve el desafío. */
export async function solvePow(seed: string, bits: number, opts: PowOptions = {}): Promise<string> {
  if (!Number.isInteger(bits) || bits < 1 || bits > POW_MAX_BITS) throw new Error("bits");
  if (typeof Worker === "undefined" || typeof Blob === "undefined") {
    return solvePowInline(seed, bits, opts.signal);
  }
  const cores = typeof navigator === "undefined" ? 2 : navigator.hardwareConcurrency;
  const count = opts.workers ?? Math.min(4, Math.max(1, Math.floor((cores || 2) / 2)));
  try {
    return await solveWithWorkers(seed, bits, count, opts.signal);
  } catch (e) {
    if (e instanceof Error && e.message === "aborted") throw e;
    return solvePowInline(seed, bits, opts.signal);
  }
}
