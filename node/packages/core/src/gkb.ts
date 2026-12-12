// GKB-1: key block con atributos ligados, KCV y huellas (spec/GKB-1.md).
// Patrón: proxy de enforcement — `WrappedKey` es el único componente que entrega el material y
// SOLO tras comprobar usage / mode / exportability / notAfter (§4). Por qué: sin enforcement el
// header sería decorativo. Cada rechazo se audita con actor, kid, KCV y motivo.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import {
  b64uDecode,
  b64uEncode,
  concat,
  ctEqual,
  hasControl,
  lp,
  lpRead,
  toHex,
  utf8,
  wipe,
} from "./bytes.js";
import { fail, GuardianError } from "./errors.js";
import { decVersion, type KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";
import { NULL_AUDIT, type AuditSink } from "./audit.js";

export const GKB_ALGS = ["aes-256", "hmac-sha256", "ec-p256", "ed25519", "raw"] as const;
export const GKB_USAGES = [
  "sign",
  "verify",
  "encrypt",
  "decrypt",
  "wrap",
  "unwrap",
  "derive",
  "mac",
] as const;
export const GKB_MODES = ["both", "generate-only", "verify-only"] as const;
export const GKB_EXPORTABILITY = ["none", "trusted", "any"] as const;

export type GkbAlg = (typeof GKB_ALGS)[number];
export type GkbUsage = (typeof GKB_USAGES)[number];
export type GkbMode = (typeof GKB_MODES)[number];
export type GkbExportability = (typeof GKB_EXPORTABILITY)[number];

export interface GkbHeader {
  readonly alg: GkbAlg;
  readonly usage: GkbUsage;
  readonly mode: GkbMode;
  readonly exportability: GkbExportability;
  readonly version: number;
  readonly kid: string;
  /** `""` (sin vencimiento) o `YYYY-MM-DDTHH:MM:SSZ` en UTC. */
  readonly notAfter: string;
}

/** Entrada sin validar: las funciones de bajo nivel validan y rechazan con el código de la spec. */
export type RawGkbHeader = { readonly [K in keyof GkbHeader]: unknown };

export type GkbOperation =
  | "sign"
  | "verify"
  | "encrypt"
  | "decrypt"
  | "wrap"
  | "unwrap"
  | "derive"
  | "mac-generate"
  | "mac-verify"
  | "export";

const GEN_USAGES: readonly string[] = ["sign", "encrypt", "wrap", "derive"];
const VER_USAGES: readonly string[] = ["verify", "decrypt", "unwrap"];
const GEN_OPS: readonly string[] = ["sign", "encrypt", "wrap", "derive", "mac-generate"];
const OP_USAGE: Readonly<Record<string, string>> = {
  sign: "sign",
  verify: "verify",
  encrypt: "encrypt",
  decrypt: "decrypt",
  wrap: "wrap",
  unwrap: "unwrap",
  derive: "derive",
  "mac-generate": "mac",
  "mac-verify": "mac",
};

const IV_LEN = 12;

function oneOf<T extends string>(list: readonly T[], v: unknown): v is T {
  return typeof v === "string" && (list as readonly string[]).includes(v);
}

/** Epoch en segundos de `notAfter`; `-1` si está vacío. Rechaza fechas inexistentes. */
export function notAfterEpoch(s: string): number {
  if (s === "") return -1;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/.exec(s);
  if (!m) return fail("INVALID_NOT_AFTER");
  const [y, mo, d, h, mi, sec] = m.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const date = new Date(0);
  date.setUTCFullYear(y, mo - 1, d);
  date.setUTCHours(h, mi, sec, 0);
  if (
    y < 1 ||
    date.getUTCFullYear() !== y ||
    date.getUTCMonth() !== mo - 1 ||
    date.getUTCDate() !== d ||
    date.getUTCHours() !== h ||
    date.getUTCMinutes() !== mi ||
    date.getUTCSeconds() !== sec
  ) {
    return fail("INVALID_NOT_AFTER");
  }
  return Math.floor(date.getTime() / 1000);
}

/** Validación de atributos (§2.1) en el orden de la spec. */
export function validateHeader(h: RawGkbHeader): asserts h is GkbHeader {
  if (!oneOf(GKB_ALGS, h.alg)) fail("INVALID_ALG");
  if (!oneOf(GKB_USAGES, h.usage)) fail("INVALID_USAGE");
  if (!oneOf(GKB_MODES, h.mode)) fail("INVALID_MODE");
  if (!oneOf(GKB_EXPORTABILITY, h.exportability)) fail("INVALID_EXPORTABILITY");
  decVersion(h.version);
  if (typeof h.kid !== "string" || h.kid === "" || hasControl(h.kid) || utf8(h.kid).length > 128) {
    fail("INVALID_KID");
  }
  if (typeof h.notAfter !== "string") fail("INVALID_NOT_AFTER");
  notAfterEpoch(h.notAfter);
  if (
    (GEN_USAGES.includes(h.usage) && h.mode === "verify-only") ||
    (VER_USAGES.includes(h.usage) && h.mode === "generate-only")
  ) {
    fail("INCONSISTENT_ATTRIBUTES");
  }
}

export function headerBytes(h: RawGkbHeader): Buffer {
  validateHeader(h);
  return concat(
    utf8("GKB1"),
    ...[h.alg, h.usage, h.mode, h.exportability, decVersion(h.version), h.kid, h.notAfter].map(lp),
  );
}

export function parseHeader(b: Uint8Array): GkbHeader {
  if (Buffer.from(b.subarray(0, 4)).toString("latin1") !== "GKB1") fail("BAD_HEADER");
  let pos = 4;
  const fields: string[] = [];
  for (let i = 0; i < 7; i++) {
    const r = lpRead(b, pos);
    pos = r.next;
    try {
      fields.push(new TextDecoder("utf-8", { fatal: true }).decode(r.field));
    } catch {
      fail("BAD_HEADER");
    }
  }
  if (pos !== b.length) fail("BAD_HEADER");
  const [alg, usage, mode, exportability, ver, kid, notAfter] = fields as [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ];
  if (!/^[1-9][0-9]{0,9}$/.test(ver)) fail("INVALID_VERSION");
  const h = { alg, usage, mode, exportability, version: Number(ver), kid, notAfter };
  validateHeader(h);
  return h;
}

function keyLengthOk(alg: GkbAlg, n: number): boolean {
  switch (alg) {
    case "aes-256":
    case "ec-p256":
    case "ed25519":
      return n === 32;
    case "hmac-sha256":
      return n >= 32 && n <= 128;
    case "raw":
      return n >= 1 && n <= 1024;
  }
}

function kbpkFor(ring: KeyDeriver, version: number, op: "issue" | "validate"): Buffer {
  return ring.derive("kek", version, ["ctx:gkb1"], op);
}

/** KCV de una clave simétrica: 6 primeros hex de `HMAC-SHA256(key, "gkb1-kcv")`. */
export function kcv(key: Uint8Array): string {
  return toHex(hmacSha256(key, utf8("gkb1-kcv"))).slice(0, 6);
}

/** Envoltura con IV inyectado: solo para vectores (no se reexporta). */
export function wrapKeyWithIv(
  ring: KeyDeriver,
  header: RawGkbHeader,
  key: Uint8Array,
  iv: Uint8Array,
): { headerHex: string; kbpkHex: string; block: string } {
  const st = ring.stateOf(Number(decVersion(header.version)));
  if (st === undefined) fail("UNKNOWN_VERSION");
  if (st !== "active") fail("VERSION_NOT_ACTIVE");
  const hb = headerBytes(header);
  validateHeader(header);
  if (!keyLengthOk(header.alg, key.length)) fail("INVALID_KEY_LENGTH");
  if (iv.length !== IV_LEN) fail("BAD_IV");
  const kbpk = kbpkFor(ring, header.version, "issue");
  try {
    const c = createCipheriv("aes-256-gcm", kbpk, iv, { authTagLength: 16 });
    c.setAAD(hb);
    const ct = Buffer.concat([c.update(key), c.final(), c.getAuthTag()]);
    return {
      headerHex: toHex(hb),
      kbpkHex: toHex(kbpk),
      block: `gkb1.${b64uEncode(hb)}.${b64uEncode(iv)}.${b64uEncode(ct)}`,
    };
  } finally {
    wipe(kbpk);
  }
}

/** Envuelve una clave con un IV de CSPRNG. Solo con versiones `active`. */
export function wrapKey(ring: KeyDeriver, header: GkbHeader, key: Uint8Array): string {
  return wrapKeyWithIv(ring, header, key, randomBytes(IV_LEN)).block;
}

/**
 * Enforcement de uso (§4) como función pura. Orden: vencimiento, export, operación conocida,
 * usage, dirección (mode). El instante exacto de `notAfter` todavía es válido.
 */
export function checkUse(
  header: RawGkbHeader,
  operation: string,
  now: number,
  destinationTrusted = false,
): void {
  validateHeader(header);
  const na = notAfterEpoch(header.notAfter);
  if (na !== -1 && now > na) fail("EXPIRED");
  if (operation === "export") {
    if (
      header.exportability === "none" ||
      (header.exportability === "trusted" && !destinationTrusted)
    ) {
      fail("EXPORT_DENIED");
    }
    return;
  }
  const usage = Object.hasOwn(OP_USAGE, operation) ? OP_USAGE[operation] : undefined;
  if (usage === undefined) fail("INVALID_OPERATION");
  if (usage !== header.usage) fail("USAGE_VIOLATION");
  const gen = GEN_OPS.includes(operation);
  if ((gen && header.mode === "verify-only") || (!gen && header.mode === "generate-only")) {
    fail("MODE_VIOLATION");
  }
}

export interface UseContext {
  /** Segundos Unix. */
  readonly now: number;
  readonly actor: string;
  readonly destinationTrusted?: boolean;
}

/** Clave desenvuelta: el material solo sale por `withKey`/`exportKey`, tras el enforcement. */
export class WrappedKey {
  readonly #material: Buffer;
  #destroyed = false;
  readonly header: GkbHeader;
  readonly kcv: string;

  constructor(
    header: GkbHeader,
    material: Uint8Array,
    private readonly audit: AuditSink,
  ) {
    this.header = header;
    this.#material = Buffer.from(material);
    this.kcv = kcv(material);
  }

  #reject(err: unknown, op: string, ctx: UseContext): never {
    const code = err instanceof GuardianError ? err.code : "ERROR";
    this.audit.record({
      action: "reject",
      actor: ctx.actor,
      kid: this.header.kid,
      kcv: this.kcv,
      reason: `${op}:${code}`,
      at: ctx.now,
    });
    throw err;
  }

  /** Comprueba el uso y, si pasa, ejecuta `fn` con el material (que no debe retenerse). */
  withKey<T>(
    operation: Exclude<GkbOperation, "export">,
    ctx: UseContext,
    fn: (key: Uint8Array) => T,
  ): T {
    if (this.#destroyed) fail("KEY_DESTROYED");
    try {
      checkUse(this.header, operation, ctx.now, ctx.destinationTrusted ?? false);
    } catch (e) {
      this.#reject(e, operation, ctx);
    }
    this.audit.record({
      action: "use",
      actor: ctx.actor,
      kid: this.header.kid,
      kcv: this.kcv,
      reason: operation,
      at: ctx.now,
    });
    return fn(this.#material);
  }

  /** Exporta una copia del material si `exportability` lo permite. */
  exportKey(ctx: UseContext): Buffer {
    if (this.#destroyed) fail("KEY_DESTROYED");
    try {
      checkUse(this.header, "export", ctx.now, ctx.destinationTrusted ?? false);
    } catch (e) {
      this.#reject(e, "export", ctx);
    }
    this.audit.record({
      action: "export",
      actor: ctx.actor,
      kid: this.header.kid,
      kcv: this.kcv,
      at: ctx.now,
    });
    return Buffer.from(this.#material);
  }

  destroy(actor: string, now: number): void {
    if (this.#destroyed) return;
    wipe(this.#material);
    this.#destroyed = true;
    this.audit.record({ action: "destroy", actor, kid: this.header.kid, kcv: this.kcv, at: now });
  }

  toString(): string {
    return `WrappedKey(kid=${this.header.kid}, kcv=${this.kcv}, material=<redacted>)`;
  }

  toJSON(): { kid: string; kcv: string; material: string } {
    return { kid: this.header.kid, kcv: this.kcv, material: "<redacted>" };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

export interface UnwrapResult {
  readonly header: GkbHeader;
  readonly key: Buffer;
}

/** Desenvuelve (§3) y devuelve header y material crudos: uso interno y vectores. */
export function unwrapRaw(ring: KeyDeriver, block: string): UnwrapResult {
  const parts = block.split(".");
  const [tag, hB64, ivB64, ctB64] = parts;
  if (
    parts.length !== 4 ||
    tag !== "gkb1" ||
    hB64 === undefined ||
    ivB64 === undefined ||
    ctB64 === undefined
  ) {
    return fail("BAD_FORMAT");
  }
  let hb: Buffer;
  let iv: Buffer;
  let ct: Buffer;
  try {
    hb = b64uDecode(hB64);
    iv = b64uDecode(ivB64);
    ct = b64uDecode(ctB64);
  } catch {
    return fail("BAD_FORMAT");
  }
  const header = parseHeader(hb);
  if (iv.length !== IV_LEN || ct.length < 17) fail("BAD_FORMAT");
  const st = ring.stateOf(header.version);
  if (st === undefined) fail("UNKNOWN_VERSION");
  if (st === "retired") fail("VERSION_RETIRED");
  const kbpk = kbpkFor(ring, header.version, "validate");
  let key: Buffer;
  try {
    const d = createDecipheriv("aes-256-gcm", kbpk, iv, { authTagLength: 16 });
    d.setAAD(hb);
    d.setAuthTag(ct.subarray(ct.length - 16));
    key = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  } catch (cause) {
    throw new GuardianError("DECRYPT_FAILED", { cause });
  } finally {
    wipe(kbpk);
  }
  if (!keyLengthOk(header.alg, key.length)) {
    wipe(key);
    fail("INVALID_KEY_LENGTH");
  }
  return { header, key };
}

/** Desenvuelve y entrega un `WrappedKey` que hace cumplir el header en cada uso. */
export function unwrapKey(
  ring: KeyDeriver,
  block: string,
  audit: AuditSink = NULL_AUDIT,
): WrappedKey {
  const { header, key } = unwrapRaw(ring, block);
  try {
    return new WrappedKey(header, key, audit);
  } finally {
    wipe(key);
  }
}

export interface Jwk {
  readonly kty?: unknown;
  readonly crv?: unknown;
  readonly x?: unknown;
  readonly y?: unknown;
}

/** Thumbprint JWK de RFC 7638 (EC P-256 y Ed25519). */
export function jwkThumbprint(jwk: Jwk): { canonical: string; thumbprint: string } {
  if (typeof jwk.x !== "string") return fail("UNSUPPORTED_KEY");
  let canonical: string;
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.y === "string") {
    canonical = JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  } else if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    canonical = JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  } else {
    return fail("UNSUPPORTED_KEY");
  }
  return {
    canonical,
    thumbprint: b64uEncode(createHash("sha256").update(canonical).digest()),
  };
}

/** Verifica un KCV esperado contra una clave (tiempo constante). */
export function verifyKcv(key: Uint8Array, expected: string): boolean {
  return ctEqual(kcv(key), expected.toLowerCase());
}
