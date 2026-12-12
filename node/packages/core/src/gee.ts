// GEE-1: cifrado en reposo con contexto (spec/GEE-1.md).
// Patrón: envelope con AAD — el blob queda ligado a versión, columna (context) y fila (recordId).
// Por qué: impide mover un ciphertext entre filas o columnas y degradar la versión de la clave.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, concat, hasControl, lp, toHex, utf8, wipe } from "./bytes.js";
import { fail, GuardianError } from "./errors.js";
import { checkSegment, decVersion, type KeyDeriver } from "./gkd.js";

const IV_LEN = 12;
const TAG_LEN = 16;

function checkRecordId(rid: unknown): asserts rid is string {
  if (typeof rid !== "string" || rid === "" || hasControl(rid) || utf8(rid).length > 255) {
    fail("INVALID_RECORD_ID");
  }
}

function kekFor(
  ring: KeyDeriver,
  version: number,
  context: string,
  op: "issue" | "validate",
): Buffer {
  try {
    checkSegment(`ctx:${context}`);
  } catch {
    return fail("INVALID_CONTEXT");
  }
  return ring.derive("kek", version, [`ctx:${context}`], op);
}

export function geeAad(version: number, context: string, recordId: string): Buffer {
  return concat(utf8("gee1"), lp(decVersion(version)), lp(context), lp(recordId));
}

export interface EncryptOptions {
  readonly context: string;
  readonly recordId: string;
  readonly plaintext: Uint8Array;
  /** Si falta, se usa la versión `active` del ring. */
  readonly version?: number;
}

/** Cifrado con IV inyectado: solo para vectores (no se reexporta). */
export function encryptWithIv(
  ring: KeyDeriver,
  opts: EncryptOptions & { readonly version: number },
  iv: Uint8Array,
): { kek: string; aad: string; blob: string } {
  const st = ring.stateOf(opts.version);
  if (st === undefined) fail("UNKNOWN_VERSION");
  if (st !== "active") fail("VERSION_NOT_ACTIVE");
  if (iv.length !== IV_LEN) fail("BAD_IV");
  checkRecordId(opts.recordId);
  const kek = kekFor(ring, opts.version, opts.context, "issue");
  const aad = geeAad(opts.version, opts.context, opts.recordId);
  try {
    const c = createCipheriv("aes-256-gcm", kek, iv, { authTagLength: TAG_LEN });
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(opts.plaintext), c.final(), c.getAuthTag()]);
    return {
      kek: toHex(kek),
      aad: toHex(aad),
      blob: `gee1.${decVersion(opts.version)}.${b64uEncode(iv)}.${b64uEncode(ct)}`,
    };
  } finally {
    wipe(kek);
  }
}

/** Cifra con un IV de 12 bytes de CSPRNG. Devuelve el blob `gee1.<v>.<iv>.<ct‖tag>`. */
export function encrypt(ring: KeyDeriver, opts: EncryptOptions): string {
  const version = opts.version ?? ring.activeVersion();
  return encryptWithIv(ring, { ...opts, version }, randomBytes(IV_LEN)).blob;
}

export function parseBlobVersion(blob: string): number {
  const parts = blob.split(".");
  const ver = parts[1];
  if (
    parts.length !== 4 ||
    parts[0] !== "gee1" ||
    ver === undefined ||
    !/^[1-9][0-9]{0,9}$/.test(ver)
  ) {
    return fail("BAD_FORMAT");
  }
  const v = Number(ver);
  if (v > 0xffffffff) fail("BAD_FORMAT");
  return v;
}

export interface DecryptOptions {
  readonly blob: string;
  /** `context` y `recordId` los aporta el llamador; no salen del blob. */
  readonly context: string;
  readonly recordId: string;
}

export function decrypt(ring: KeyDeriver, opts: DecryptOptions): Buffer {
  const v = parseBlobVersion(opts.blob);
  const parts = opts.blob.split(".");
  const st = ring.stateOf(v);
  if (st === undefined) fail("UNKNOWN_VERSION");
  if (st === "retired") fail("VERSION_RETIRED");
  let iv: Buffer;
  let ct: Buffer;
  try {
    iv = b64uDecode(parts[2] ?? "");
    ct = b64uDecode(parts[3] ?? "");
  } catch {
    return fail("BAD_FORMAT");
  }
  if (iv.length !== IV_LEN || ct.length < TAG_LEN) fail("BAD_FORMAT");
  checkRecordId(opts.recordId);
  const kek = kekFor(ring, v, opts.context, "validate");
  try {
    const d = createDecipheriv("aes-256-gcm", kek, iv, { authTagLength: TAG_LEN });
    d.setAAD(geeAad(v, opts.context, opts.recordId));
    d.setAuthTag(ct.subarray(ct.length - TAG_LEN));
    return Buffer.concat([d.update(ct.subarray(0, ct.length - TAG_LEN)), d.final()]);
  } catch (cause) {
    // un único error genérico: no distinguir el motivo
    throw new GuardianError("DECRYPT_FAILED", { cause });
  } finally {
    wipe(kek);
  }
}

/**
 * Re-cifrado de la rotación (§4): idempotente. Un blob que ya está en la versión activa se
 * devuelve igual; si no, se descifra y se vuelve a cifrar con la versión `active` (IV nuevo).
 */
export function reencrypt(ring: KeyDeriver, opts: DecryptOptions): string {
  const target = ring.activeVersion();
  if (parseBlobVersion(opts.blob) === target) return opts.blob;
  const plaintext = decrypt(ring, opts);
  try {
    return encrypt(ring, {
      context: opts.context,
      recordId: opts.recordId,
      plaintext,
      version: target,
    });
  } finally {
    wipe(plaintext);
  }
}
