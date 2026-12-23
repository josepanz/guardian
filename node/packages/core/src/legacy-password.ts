// Hashes de contraseña heredados (importación de usuarios desde otros sistemas). Solo VERIFICAN:
// al primer login correcto `needsRehash` fuerza el rehash a Argon2id. Fail-closed: forma inválida o
// fuera de los topes anti-DoS → `false`, nunca excepción. La contraseña no se trunca en silencio.
import { pbkdf2, scrypt, timingSafeEqual } from "node:crypto";
import bcrypt from "bcryptjs";
import { utf8 } from "./bytes.js";

export type LegacyHashFormat = "argon2id" | "bcrypt" | "pbkdf2" | "scrypt";

/** Topes anti-DoS de los parámetros declarados por el hash importado. */
export const LEGACY_LIMITS = {
  /** Costo máximo de bcrypt: 14 (≈ 1 s de CPU en JS); el 15 (≈ 2,5 s) ya no se acepta. */
  bcryptMaxCost: 14,
  bcryptMaxPasswordBytes: 72,
  pbkdf2MinIterations: 1000,
  pbkdf2MaxIterations: 2_000_000,
  scryptMaxLn: 20,
  scryptMaxR: 32,
  scryptMaxP: 16,
  /** Memoria de scrypt (128·N·r) máxima: 256 MiB (p. ej. ln=18 con r=8). */
  scryptMaxMemoryBytes: 1 << 28,
  argon2MaxMemoryKib: 262_144,
  argon2MaxTime: 10,
  argon2MaxParallelism: 16,
} as const;

const BCRYPT_RE = /^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$/;
const ARGON2_RE = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/;
const PBKDF2_RE =
  /^\$pbkdf2-(sha256|sha512)\$(?:i=)?(\d{1,9})\$([A-Za-z0-9+/.\-_]+={0,2})\$([A-Za-z0-9+/.\-_]+={0,2})$/;
const SCRYPT_RE =
  /^\$scrypt\$ln=(\d{1,2}),r=(\d{1,3}),p=(\d{1,3})\$([A-Za-z0-9+/.\-_]+={0,2})\$([A-Za-z0-9+/.\-_]+={0,2})$/;

type Parsed =
  | { readonly kind: "argon2id" }
  | { readonly kind: "bcrypt"; readonly cost: number }
  | {
      readonly kind: "pbkdf2";
      readonly digest: "sha256" | "sha512";
      readonly iterations: number;
      readonly salt: Buffer;
      readonly hash: Buffer;
    }
  | {
      readonly kind: "scrypt";
      readonly n: number;
      readonly r: number;
      readonly p: number;
      readonly salt: Buffer;
      readonly hash: Buffer;
    };

/** Base64 estándar, url-safe o "adapted base64" de passlib (`.` en lugar de `+`), con o sin relleno. */
function decodeB64(s: string): Buffer | null {
  const b = Buffer.from(s.replace(/\./g, "+").replace(/-/g, "+").replace(/_/g, "/"), "base64");
  return b.length > 0 ? b : null;
}

function inBytes(b: Buffer | null, min: number, max: number): b is Buffer {
  return b !== null && b.length >= min && b.length <= max;
}

/** Interpreta el hash: `null` si no tiene forma conocida o excede los topes. */
function parse(hash: string): Parsed | null {
  if (typeof hash !== "string" || hash.length === 0 || hash.length > 1024) return null;
  let m: RegExpExecArray | null;
  if ((m = ARGON2_RE.exec(hash))) {
    const [mem, t, p] = [Number(m[1]), Number(m[2]), Number(m[3])];
    if (
      mem < 8 ||
      mem > LEGACY_LIMITS.argon2MaxMemoryKib ||
      t < 1 ||
      t > LEGACY_LIMITS.argon2MaxTime ||
      p < 1 ||
      p > LEGACY_LIMITS.argon2MaxParallelism
    )
      return null;
    return { kind: "argon2id" };
  }
  if ((m = BCRYPT_RE.exec(hash))) {
    const cost = Number(m[1]);
    if (cost < 4 || cost > LEGACY_LIMITS.bcryptMaxCost) return null;
    return { kind: "bcrypt", cost };
  }
  if ((m = PBKDF2_RE.exec(hash))) {
    const iterations = Number(m[2]);
    if (
      iterations < LEGACY_LIMITS.pbkdf2MinIterations ||
      iterations > LEGACY_LIMITS.pbkdf2MaxIterations
    )
      return null;
    const salt = decodeB64(m[3] ?? "");
    const h = decodeB64(m[4] ?? "");
    if (!inBytes(salt, 1, 1024) || !inBytes(h, 16, 128)) return null;
    return {
      kind: "pbkdf2",
      digest: m[1] === "sha512" ? "sha512" : "sha256",
      iterations,
      salt,
      hash: h,
    };
  }
  if ((m = SCRYPT_RE.exec(hash))) {
    const ln = Number(m[1]);
    const r = Number(m[2]);
    const p = Number(m[3]);
    if (
      ln < 1 ||
      ln > LEGACY_LIMITS.scryptMaxLn ||
      r < 1 ||
      r > LEGACY_LIMITS.scryptMaxR ||
      p < 1 ||
      p > LEGACY_LIMITS.scryptMaxP ||
      128 * 2 ** ln * r > LEGACY_LIMITS.scryptMaxMemoryBytes
    )
      return null;
    const salt = decodeB64(m[4] ?? "");
    const h = decodeB64(m[5] ?? "");
    if (!inBytes(salt, 1, 1024) || !inBytes(h, 16, 128)) return null;
    return { kind: "scrypt", n: 2 ** ln, r, p, salt, hash: h };
  }
  return null;
}

/** Formato del hash almacenado (por forma, sin validar topes); `null` si es desconocido. */
export function legacyHashFormat(hash: string): LegacyHashFormat | null {
  if (typeof hash !== "string") return null;
  if (hash.startsWith("$argon2id$")) return "argon2id";
  if (/^\$2[aby]\$/.test(hash)) return "bcrypt";
  if (/^\$pbkdf2-sha(256|512)\$/.test(hash)) return "pbkdf2";
  if (hash.startsWith("$scrypt$")) return "scrypt";
  return null;
}

/** `true` si el hash es importable: forma conocida y parámetros dentro de los topes (no verifica clave). */
export function isAcceptedImportHash(hash: string): boolean {
  return parse(hash) !== null;
}

function derive(f: (cb: (e: Error | null, k: Buffer) => void) => void): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    f((e, k) => {
      if (e) reject(e);
      else resolve(k);
    });
  });
}

/** Se lanza cuando no hay cupo para otra verificación de hash heredado (saturación). */
export class LegacyVerifyBusyError extends Error {
  constructor() {
    super("LEGACY_VERIFY_BUSY");
    this.name = "LegacyVerifyBusyError";
  }
}

export interface LegacyVerifyGateOptions {
  /** Verificaciones heredadas simultáneas en todo el proceso (por defecto 2). */
  readonly maxConcurrent?: number;
  /** Espera máxima por un cupo, en ms (por defecto 2000). */
  readonly maxWaitMs?: number;
  /** Esperas encoladas como máximo; más allá se rechaza al instante (por defecto 16). */
  readonly maxQueue?: number;
}

/**
 * Limitador GLOBAL de verificaciones de hashes heredados: bcrypt/PBKDF2/scrypt de un hash importado
 * cuestan órdenes de magnitud más que Argon2id con los parámetros vigentes, así que se acota cuántas
 * corren a la vez y cuánto se espera; pasado el tope se rechaza con `LegacyVerifyBusyError`.
 */
export class LegacyVerifyGate {
  #active = 0;
  readonly #waiters: Array<() => void> = [];
  #maxConcurrent: number;
  #maxWaitMs: number;
  #maxQueue: number;

  constructor(options: LegacyVerifyGateOptions = {}) {
    this.#maxConcurrent = Math.max(1, options.maxConcurrent ?? 2);
    this.#maxWaitMs = Math.max(0, options.maxWaitMs ?? 2000);
    this.#maxQueue = Math.max(0, options.maxQueue ?? 16);
  }

  configure(options: LegacyVerifyGateOptions): void {
    if (options.maxConcurrent !== undefined)
      this.#maxConcurrent = Math.max(1, options.maxConcurrent);
    if (options.maxWaitMs !== undefined) this.#maxWaitMs = Math.max(0, options.maxWaitMs);
    if (options.maxQueue !== undefined) this.#maxQueue = Math.max(0, options.maxQueue);
  }

  get active(): number {
    return this.#active;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    await this.#acquire();
    try {
      return await task();
    } finally {
      this.#release();
    }
  }

  #acquire(): Promise<void> {
    if (this.#active < this.#maxConcurrent) {
      this.#active += 1;
      return Promise.resolve();
    }
    if (this.#waiters.length >= this.#maxQueue || this.#maxWaitMs === 0) {
      return Promise.reject(new LegacyVerifyBusyError());
    }
    return new Promise<void>((resolve, reject) => {
      const grant = (): void => {
        clearTimeout(timer);
        resolve(); // el cupo ya está contado: lo traspasa #release
      };
      const timer = setTimeout(() => {
        const i = this.#waiters.indexOf(grant);
        if (i >= 0) this.#waiters.splice(i, 1);
        reject(new LegacyVerifyBusyError());
      }, this.#maxWaitMs);
      this.#waiters.push(grant);
    });
  }

  #release(): void {
    const next = this.#waiters.shift();
    if (next === undefined) this.#active -= 1;
    else next(); // traspasa el cupo sin soltarlo
  }
}

/** Limitador del proceso; el servidor lo ajusta al arrancar con `configureLegacyVerification`. */
export const legacyVerifyGate = new LegacyVerifyGate();

export function configureLegacyVerification(options: LegacyVerifyGateOptions): void {
  legacyVerifyGate.configure(options);
}

/**
 * Verifica contra un hash no-Argon2id (bcrypt, PBKDF2, scrypt). Cualquier fallo → `false`; la única
 * excepción es la saturación (`LegacyVerifyBusyError`), que el llamador distingue de una clave mala.
 */
export async function verifyLegacyPassword(hash: string, password: string): Promise<boolean> {
  const p = parse(hash);
  if (p === null || p.kind === "argon2id") return false;
  return legacyVerifyGate.run(() => verifyParsed(p, hash, password));
}

async function verifyParsed(p: Parsed, hash: string, password: string): Promise<boolean> {
  try {
    if (p.kind === "argon2id") return false;
    const pw = utf8(password);
    if (p.kind === "bcrypt") {
      if (pw.length > LEGACY_LIMITS.bcryptMaxPasswordBytes) return false;
      return await bcrypt.compare(password, hash);
    }
    const key =
      p.kind === "pbkdf2"
        ? await derive((cb) => {
            pbkdf2(pw, p.salt, p.iterations, p.hash.length, p.digest, cb);
          })
        : await derive((cb) => {
            scrypt(
              pw,
              p.salt,
              p.hash.length,
              {
                N: p.n,
                r: p.r,
                p: p.p,
                maxmem: 128 * p.n * p.r + 128 * p.r * p.p + (1 << 20),
              },
              cb,
            );
          });
    return key.length === p.hash.length && timingSafeEqual(key, p.hash);
  } catch {
    return false;
  }
}
