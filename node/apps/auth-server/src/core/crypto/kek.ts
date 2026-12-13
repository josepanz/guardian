// KEK (key-encryption key) del provider `db`. Patrón: strategy de fuentes (env, archivo, pkcs11) +
// envoltura AES-256-GCM de las ROOT. La KEK NUNCA está en la base: sale del entorno de despliegue
// (archivo montado; variable solo en desarrollo) o de un HSM. Sin primitivas nuevas: AES-256-GCM
// con IV de 12 bytes de CSPRNG; el AAD liga la ROOT envuelta a su versión (`guardian:root:v<n>`,
// una sola parte variable y decimal canónica, sin ambigüedad). Layout guardado: iv ‖ ct ‖ tag.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { GuardianError, NotImplementedError, wipe } from "@josepanz/guardian-core";
import type { AppConfig } from "../config";

const IV_LEN = 12;
const TAG_LEN = 16;
export const KEK_LEN = 32;
/** Largo de una ROOT generada por el servidor (GKD-1 exige >= 32 bytes). */
export const ROOT_LEN = 32;
const KEK_ENV = /^GUARDIAN_KEK_V([1-9][0-9]{0,9})$/;

/** AAD de una ROOT envuelta: ligada a su versión (un blob no se puede mover a otra versión). */
export const rootAad = (rootVersion: number): Buffer =>
  Buffer.from(`guardian:root:v${String(rootVersion)}`, "utf8");

function parseKek(hex: string, code: string): Buffer {
  const text = hex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new GuardianError(code);
  return Buffer.from(text, "hex");
}

/** KEK por versión. `toString` y `toJSON` no exponen material. */
export class KekSet {
  readonly #keys = new Map<number, Buffer>();

  constructor(entries: readonly (readonly [number, Buffer])[] = []) {
    for (const [version, key] of entries) {
      if (key.length !== KEK_LEN) throw new GuardianError("KEK_BAD_LENGTH");
      if (this.#keys.has(version)) throw new GuardianError("KEK_DUPLICATE_VERSION");
      this.#keys.set(version, Buffer.from(key));
    }
  }

  /**
   * Lee la KEK de las fuentes configuradas: variables `GUARDIAN_KEK_V<n>` y archivos
   * (`GUARDIAN_KEK_FILES`). Una versión repetida en dos fuentes es un error (ambigüedad).
   */
  static async load(cfg: AppConfig["masterKey"]["kek"]): Promise<KekSet> {
    const entries: [number, Buffer][] = [];
    for (const [name, value] of Object.entries(cfg.env)) {
      const m = KEK_ENV.exec(name);
      if (m?.[1] === undefined || value === undefined) continue;
      entries.push([Number(m[1]), parseKek(value, "KEK_BAD_FORMAT")]);
    }
    for (const [version, path] of Object.entries(cfg.files)) {
      let text: string;
      try {
        text = await readFile(path, "utf8");
      } catch (cause) {
        throw new GuardianError("KEK_UNREADABLE", { cause });
      }
      entries.push([Number(version), parseKek(text, "KEK_BAD_FORMAT")]);
    }
    if (entries.length === 0) throw new GuardianError("KEK_MISSING");
    return new KekSet(entries);
  }

  /**
   * Fuente PKCS#11: fuera de alcance por decisión del dueño (roadmap HSM). Ninguna variable la elige:
   * existe solo para que el contrato quede explícito y falle con un código claro, nunca en silencio.
   */
  static pkcs11(): Promise<KekSet> {
    return Promise.reject(
      new NotImplementedError("KEK desde PKCS#11 (HSM, roadmap): usar GUARDIAN_KEK_FILES"),
    );
  }

  versions(): number[] {
    return [...this.#keys.keys()].sort((a, b) => a - b);
  }

  /** Versión más alta: la que cifra ROOT nuevas y la que usa el rewrap por defecto. */
  latest(): number {
    const v = this.versions().at(-1);
    if (v === undefined) throw new GuardianError("KEK_MISSING");
    return v;
  }

  has(version: number): boolean {
    return this.#keys.has(version);
  }

  /** Copia del material de una versión (el llamador la borra con `wipe`). */
  copyOf(version: number): Buffer {
    const key = this.#keys.get(version);
    if (key === undefined) throw new GuardianError("KEK_VERSION_UNKNOWN");
    return Buffer.from(key);
  }

  destroy(): void {
    for (const k of this.#keys.values()) wipe(k);
    this.#keys.clear();
  }

  toString(): string {
    return `KekSet(versions=${this.versions().join(",")}, material=<redacted>)`;
  }

  toJSON(): { versions: number[]; material: string } {
    return { versions: this.versions(), material: "<redacted>" };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

/** AES-256-GCM con AAD explícito: `iv(12) ‖ ct ‖ tag(16)`. */
export function wrapBytes(
  kek: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (kek.length !== KEK_LEN) throw new GuardianError("KEK_BAD_LENGTH");
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv("aes-256-gcm", kek, iv, { authTagLength: TAG_LEN });
  cipher.setAAD(aad);
  return Uint8Array.from(
    Buffer.concat([iv, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]),
  );
}

/** Inverso de `wrapBytes`; una KEK equivocada o un blob alterado dan un único error `failCode`. */
export function unwrapBytes(
  kek: Uint8Array,
  aad: Uint8Array,
  wrapped: Uint8Array,
  failCode: string,
): Buffer {
  if (kek.length !== KEK_LEN) throw new GuardianError("KEK_BAD_LENGTH");
  if (wrapped.length < IV_LEN + TAG_LEN + 1) throw new GuardianError("WRAPPED_ROOT_BAD_FORMAT");
  const blob = Buffer.from(wrapped.buffer, wrapped.byteOffset, wrapped.byteLength);
  try {
    const decipher = createDecipheriv("aes-256-gcm", kek, blob.subarray(0, IV_LEN), {
      authTagLength: TAG_LEN,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(blob.subarray(blob.length - TAG_LEN));
    return Buffer.concat([
      decipher.update(blob.subarray(IV_LEN, blob.length - TAG_LEN)),
      decipher.final(),
    ]);
  } catch (cause) {
    throw new GuardianError(failCode, { cause });
  }
}

/** Cifra la ROOT con la KEK: `iv(12) ‖ ct ‖ tag(16)`. */
export function wrapRoot(
  kek: Uint8Array,
  rootVersion: number,
  root: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return wrapBytes(kek, rootAad(rootVersion), root);
}

/** Descifra la ROOT; una KEK equivocada o un blob alterado dan un único error genérico. */
export function unwrapRoot(kek: Uint8Array, rootVersion: number, wrapped: Uint8Array): Buffer {
  return unwrapBytes(kek, rootAad(rootVersion), wrapped, "ROOT_UNWRAP_FAILED");
}
