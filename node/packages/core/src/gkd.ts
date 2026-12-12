// GKD-1: derivación jerárquica desde la master key (spec/GKD-1.md).
// Patrón: funciones puras de derivación + `KeyRing` (registry de versiones con su estado, §3.5) que
// aplica la política active / verify-only / retired. Por qué: ningún algoritmo toca la ROOT directo.
import { createHash } from "node:crypto";
import { concat, fromHex, hasControl, lp, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import { hkdfExpand, hkdfExtract } from "./hkdf.js";

export const PURPOSES = [
  "kek",
  "apikey",
  "apikey-lookup",
  "refresh",
  "captcha",
  "csrf",
  "otp",
  "webhook",
  "session",
  "audit-chain",
] as const;
export type Purpose = (typeof PURPOSES)[number];

export type VersionState = "active" | "verify-only" | "retired";
export type VersionOperation = "issue" | "validate";

const GKD_SALT = createHash("sha256").update("guardian/gkd/1").digest();
const SEGMENT_RE = /^[a-z][a-z0-9-]{0,31}:[\s\S]+$/;

export function isPurpose(p: string): p is Purpose {
  return (PURPOSES as readonly string[]).includes(p);
}

/** `dec(v)`: versión entera 1..2^32-1 en decimal canónico. */
export function decVersion(v: unknown): string {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 0xffffffff) {
    return fail("INVALID_VERSION");
  }
  return String(v);
}

/** Valida un segmento `tipo:valor` (GKD-1 §3.3). */
export function checkSegment(seg: unknown): asserts seg is string {
  if (typeof seg !== "string" || !SEGMENT_RE.test(seg) || hasControl(seg)) {
    return fail("INVALID_SEGMENT");
  }
  if (utf8(seg).length > 255) fail("INVALID_SEGMENT");
}

export function gkdPrk(root: Uint8Array): Buffer {
  if (root.length < 32) return fail("ROOT_TOO_SHORT");
  return hkdfExtract(GKD_SALT, root);
}

export function gkdK(root: Uint8Array, purpose: string, version: number): Buffer {
  const prk = gkdPrk(root);
  try {
    if (!isPurpose(purpose)) return fail("UNKNOWN_PURPOSE");
    const info = concat(utf8("gkd1"), lp("purpose"), lp(purpose), lp(decVersion(version)));
    return hkdfExpand(prk, info, 32);
  } finally {
    wipe(prk);
  }
}

export function gkdChild(key: Uint8Array, segment: string): Buffer {
  checkSegment(segment);
  return hkdfExpand(key, concat(utf8("gkd1"), lp("child"), lp(segment)), 32);
}

/** `SK(purpose, v, segments)`; con 0 segmentos devuelve `K(purpose, v)`. */
export function gkdSk(
  root: Uint8Array,
  purpose: string,
  version: number,
  segments: readonly string[] = [],
): Buffer {
  let k = gkdK(root, purpose, version);
  for (const seg of segments) {
    const next = gkdChild(k, seg);
    wipe(k);
    k = next;
  }
  return k;
}

/** Delegación de subárbol (§3.4): deriva desde una clave intermedia sin conocer la ROOT. */
export function gkdDelegate(key: Uint8Array, segments: readonly string[]): Buffer {
  let k: Buffer = Buffer.from(key);
  for (const seg of segments) {
    const next = gkdChild(k, seg);
    wipe(k);
    k = next;
  }
  return k;
}

/** Política de estados de versión (§3.5). */
export function versionPolicy(state: string, operation: string): void {
  if (!["active", "verify-only", "retired"].includes(state)) fail("INVALID_ARGUMENT");
  if (operation !== "issue" && operation !== "validate") fail("INVALID_ARGUMENT");
  if (state === "retired") fail("VERSION_RETIRED");
  if (state === "verify-only" && operation === "issue") fail("VERSION_NOT_ACTIVE");
}

export interface MasterKeyMaterial {
  readonly version: number;
  readonly root: Uint8Array;
  readonly state: VersionState;
}

/** Abstracción mínima que consumen GAK/GRS/GEE/GCT/GKB/OTP/TOKENS: derivar claves por versión. */
export interface KeyDeriver {
  stateOf(version: number): VersionState | undefined;
  activeVersion(): number;
  /** Deriva `SK`; aplica la política de estado de §3.5 para la operación indicada. */
  derive(
    purpose: Purpose,
    version: number,
    segments: readonly string[],
    operation: VersionOperation,
  ): Buffer;
}

/** Conjunto de master keys versionadas. `toString`/`toJSON` no exponen material. */
export class KeyRing implements KeyDeriver {
  readonly #entries = new Map<number, { root: Buffer; state: VersionState }>();

  constructor(materials: readonly MasterKeyMaterial[]) {
    for (const m of materials) {
      decVersion(m.version);
      if (m.root.length < 32) fail("ROOT_TOO_SHORT");
      if (this.#entries.has(m.version)) fail("DUPLICATE_VERSION");
      this.#entries.set(m.version, { root: Buffer.from(m.root), state: m.state });
    }
  }

  /** Atajo con una sola ROOT en hex (útil para vectores y pruebas; no para producción). */
  static fromRootHex(rootHex: string, states: Readonly<Record<string, VersionState>>): KeyRing {
    const root = fromHex(rootHex);
    return new KeyRing(
      Object.entries(states).map(([v, state]) => ({ version: Number(v), root, state })),
    );
  }

  stateOf(version: number): VersionState | undefined {
    return this.#entries.get(version)?.state;
  }

  versions(): number[] {
    return [...this.#entries.keys()].sort((a, b) => a - b);
  }

  /** La mayor versión `active` (solo una DEBERÍA estar activa, §3.5). */
  activeVersion(): number {
    const active = this.versions().filter((v) => this.#entries.get(v)?.state === "active");
    const v = active[active.length - 1];
    return v === undefined ? fail("NO_ACTIVE_VERSION") : v;
  }

  /** Para emitir/cifrar/firmar: versión conocida y `active`; todo lo demás es `VERSION_NOT_ACTIVE`. */
  requireActive(version: number): void {
    const st = this.stateOf(version);
    if (st === undefined) fail("UNKNOWN_VERSION");
    if (st !== "active") fail("VERSION_NOT_ACTIVE");
  }

  /** Para validar/descifrar: `retired` se rechaza; `active` y `verify-only` pasan. */
  requireReadable(version: number): void {
    const st = this.stateOf(version);
    if (st === undefined) fail("UNKNOWN_VERSION");
    if (st === "retired") fail("VERSION_RETIRED");
  }

  derive(
    purpose: Purpose,
    version: number,
    segments: readonly string[],
    operation: VersionOperation,
  ): Buffer {
    const entry = this.#entries.get(version);
    if (entry === undefined) return fail("UNKNOWN_VERSION");
    versionPolicy(entry.state, operation);
    return gkdSk(entry.root, purpose, version, segments);
  }

  /** Borra los roots de memoria (best-effort). */
  destroy(): void {
    for (const e of this.#entries.values()) wipe(e.root);
    this.#entries.clear();
  }

  toString(): string {
    return `KeyRing(versions=${this.versions().join(",")}, material=<redacted>)`;
  }

  toJSON(): { versions: number[]; material: string } {
    return { versions: this.versions(), material: "<redacted>" };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}
