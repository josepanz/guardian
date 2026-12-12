// GHE-1: envelope híbrido/post-cuántico (spec/GHE-1.md). Patrón: strategy por KEM (`xwing`,
// `mlkem1024`) detrás de un mismo esquema HPKE-base: encapsular, HKDF con info ligado al contexto y
// AES-256-GCM. Por qué: el formato `ghe1.<kemId>.…` deja elegir el KEM por perfil sin tocar el resto.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, concat, hasControl, lp, utf8, wipe } from "./bytes.js";
import { fail, GuardianError } from "./errors.js";
import { hkdfExpand, hkdfExtract } from "./hkdf.js";
import { mlkemDecaps, mlkemEncapsDerand, mlkemKeygen } from "./mlkem.js";
import { isPqProfile, profileSpec, type KemId, type PqProfile } from "./pq-profiles.js";
import {
  XWING_CIPHERTEXT_LEN,
  XWING_ESEED_LEN,
  XWING_PUBLIC_KEY_LEN,
  XWING_SEED_LEN,
  xwingDecapsulate,
  xwingEncapsulateDerand,
  xwingPublicKey,
} from "./xwing.js";

const IV_LEN = 12;
const TAG_LEN = 16;
const SALT = createHash("sha256").update("guardian/ghe/1").digest();

interface KemImpl {
  readonly publicKeyLen: number;
  readonly ciphertextLen: number;
  readonly seedLen: number;
  readonly eseedLen: number;
  publicKey(seed: Uint8Array): Buffer;
  encaps(pk: Uint8Array, eseed: Uint8Array): { ss: Buffer; ct: Buffer };
  decaps(ct: Uint8Array, seed: Uint8Array): Buffer;
}

const MLKEM1024 = "ML-KEM-1024";

const KEMS: Readonly<Record<KemId, KemImpl>> = {
  xwing: {
    publicKeyLen: XWING_PUBLIC_KEY_LEN,
    ciphertextLen: XWING_CIPHERTEXT_LEN,
    seedLen: XWING_SEED_LEN,
    eseedLen: XWING_ESEED_LEN,
    publicKey: xwingPublicKey,
    encaps: xwingEncapsulateDerand,
    decaps: xwingDecapsulate,
  },
  mlkem1024: {
    publicKeyLen: 1568,
    ciphertextLen: 1568,
    seedLen: 64,
    eseedLen: 32,
    publicKey: (seed) => Buffer.from(mlkemKeygen(MLKEM1024, seed).ek),
    encaps: (pk, eseed) => {
      const r = mlkemEncapsDerand(MLKEM1024, pk, eseed);
      return { ss: Buffer.from(r.k), ct: Buffer.from(r.c) };
    },
    decaps: (ct, seed) => {
      const dk = mlkemKeygen(MLKEM1024, seed).dk;
      try {
        return Buffer.from(mlkemDecaps(MLKEM1024, dk, ct));
      } finally {
        wipe(dk);
      }
    },
  },
};

function kemImpl(kemId: string): KemImpl {
  if (!Object.hasOwn(KEMS, kemId)) return fail("UNKNOWN_KEM");
  const k = KEMS[kemId as KemId]; // validado por hasOwn contra la lista cerrada
  return k;
}

function checkContext(context: unknown): asserts context is string {
  if (
    typeof context !== "string" ||
    context === "" ||
    hasControl(context) ||
    utf8(context).length > 255
  ) {
    fail("INVALID_CONTEXT");
  }
}

function info(kemId: string, context: string): Buffer {
  return concat(utf8("ghe1"), lp(kemId), lp(context));
}

function deriveKey(ss: Uint8Array, kemId: string, context: string): Buffer {
  const prk = hkdfExtract(SALT, ss);
  try {
    return hkdfExpand(prk, info(kemId, context), 32);
  } finally {
    wipe(prk);
  }
}

function aadOf(kemId: string, context: string, kemCt: Uint8Array): Buffer {
  return concat(info(kemId, context), lp(kemCt));
}

export interface KemKeyPair {
  readonly publicKey: Buffer;
  /** Semilla privada (32 bytes `xwing`, 64 bytes `mlkem1024`). Borrar con `wipe` al terminar. */
  readonly privateKey: Buffer;
}

export function gheGenerateKeyPair(kemId: string): KemKeyPair {
  const k = kemImpl(kemId);
  const privateKey = randomBytes(k.seedLen);
  return { publicKey: k.publicKey(privateKey), privateKey };
}

/** Clave pública del destinatario a partir de su semilla privada. */
export function ghePublicKey(kemId: string, privateKey: Uint8Array): Buffer {
  const k = kemImpl(kemId);
  if (privateKey.length !== k.seedLen) return fail("BAD_KEY_LENGTH");
  return k.publicKey(privateKey);
}

/** KEM permitidos para un perfil; `classic` no ofrece ninguno (`PROFILE_FORBIDS`). */
export function allowedKemIds(profile: PqProfile): readonly KemId[] {
  const spec = profileSpec(profile);
  if (spec.kemIds.length === 0) return fail("PROFILE_FORBIDS");
  return spec.kemIds;
}

export interface GheOptionsBase {
  readonly context: string;
  /** Perfil que restringe el KEM; si falta, rige `allowedKemIds` (o ninguna restricción). */
  readonly profile?: PqProfile;
  readonly allowedKemIds?: readonly string[];
}

function allowedList(o: GheOptionsBase): readonly string[] | undefined {
  if (o.allowedKemIds !== undefined) return o.allowedKemIds;
  if (o.profile !== undefined) {
    if (!isPqProfile(o.profile)) return fail("UNKNOWN_PROFILE");
    return allowedKemIds(o.profile);
  }
  return undefined;
}

export interface GheSealOptions extends GheOptionsBase {
  readonly kemId: string;
  readonly recipientPublicKey: Uint8Array;
  readonly plaintext: Uint8Array;
}

/** Sellado con `eseed` e IV inyectados: solo para vectores (no se reexporta). */
export function sealWithRandomness(
  o: GheSealOptions,
  eseed: Uint8Array,
  iv: Uint8Array,
): { shared: string; key: string; aad: string; envelope: string } {
  checkContext(o.context);
  const k = kemImpl(o.kemId);
  const allowed = allowedList(o);
  if (allowed !== undefined && !allowed.includes(o.kemId)) fail("KEM_NOT_ALLOWED");
  if (o.recipientPublicKey.length !== k.publicKeyLen) fail("BAD_KEY_LENGTH");
  if (eseed.length !== k.eseedLen) fail("BAD_SEED_LENGTH");
  if (iv.length !== IV_LEN) fail("BAD_IV");
  const { ss, ct } = k.encaps(o.recipientPublicKey, eseed);
  const key = deriveKey(ss, o.kemId, o.context);
  const aad = aadOf(o.kemId, o.context, ct);
  try {
    const c = createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LEN });
    c.setAAD(aad);
    const body = Buffer.concat([c.update(o.plaintext), c.final(), c.getAuthTag()]);
    return {
      shared: ss.toString("hex"),
      key: key.toString("hex"),
      aad: aad.toString("hex"),
      envelope: `ghe1.${o.kemId}.${b64uEncode(ct)}.${b64uEncode(iv)}.${b64uEncode(body)}`,
    };
  } finally {
    wipe(ss);
    wipe(key);
  }
}

/** Sella `plaintext` para el destinatario. El IV y la encapsulación salen de CSPRNG. */
export function gheSeal(o: GheSealOptions): string {
  const k = kemImpl(o.kemId);
  const eseed = randomBytes(k.eseedLen);
  try {
    return sealWithRandomness(o, eseed, randomBytes(IV_LEN)).envelope;
  } finally {
    wipe(eseed);
  }
}

export interface GheOpenOptions extends GheOptionsBase {
  readonly envelope: string;
  /** Semilla privada del destinatario. */
  readonly recipientPrivateKey: Uint8Array;
}

/** `kemId` de un sobre sin abrirlo (para elegir la clave del destinatario). */
export function gheKemId(envelope: string): string {
  const parts = envelope.split(".");
  const id = parts[1];
  if (
    parts.length !== 5 ||
    parts[0] !== "ghe1" ||
    id === undefined ||
    !/^[a-z0-9]{1,32}$/.test(id)
  ) {
    return fail("BAD_FORMAT");
  }
  return id;
}

export function gheOpen(o: GheOpenOptions): Buffer {
  const kemId = gheKemId(o.envelope);
  const parts = o.envelope.split(".");
  let kemCt: Buffer;
  let iv: Buffer;
  let body: Buffer;
  try {
    kemCt = b64uDecode(parts[2] ?? "");
    iv = b64uDecode(parts[3] ?? "");
    body = b64uDecode(parts[4] ?? "");
  } catch {
    return fail("BAD_FORMAT");
  }
  const k = kemImpl(kemId);
  const allowed = allowedList(o);
  if (allowed !== undefined && !allowed.includes(kemId)) fail("KEM_NOT_ALLOWED");
  if (kemCt.length !== k.ciphertextLen || iv.length !== IV_LEN || body.length < TAG_LEN) {
    fail("BAD_FORMAT");
  }
  checkContext(o.context);
  if (o.recipientPrivateKey.length !== k.seedLen) fail("BAD_KEY_LENGTH");
  const ss = k.decaps(kemCt, o.recipientPrivateKey);
  const key = deriveKey(ss, kemId, o.context);
  try {
    const d = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LEN });
    d.setAAD(aadOf(kemId, o.context, kemCt));
    d.setAuthTag(body.subarray(body.length - TAG_LEN));
    return Buffer.concat([d.update(body.subarray(0, body.length - TAG_LEN)), d.final()]);
  } catch (cause) {
    // un único error genérico: no distinguir el motivo (incluye el rechazo implícito del KEM)
    throw new GuardianError("DECRYPT_FAILED", { cause });
  } finally {
    wipe(ss);
    wipe(key);
  }
}
