// JWS híbrido y post-cuántico (spec/PQ-PROFILES §3-§6). Patrón: verificador guiado por perfil:
// la política (no el emisor del token) fija el conjunto de firmas exigido; el `alg` sale de la
// clave registrada y el del header solo se compara. Firmas: ES256 (JOSE) y ML-DSA-65 (contexto vacío).
import type { KeyObject } from "node:crypto";
import { es256Sign, es256Verify, p256PublicKeyFromXY } from "./asym.js";
import { b64uDecode, b64uEncode, utf8 } from "./bytes.js";
import { fail } from "./errors.js";
import { isJsonObject, parseStrictJsonBytes, type JsonObject, type JsonValue } from "./json.js";
import { mldsa65Sign, mldsa65Verify } from "./mldsa.js";
import { JWS_ALGS, profileSpec, type JwsAlg } from "./pq-profiles.js";

export interface EsSigner {
  readonly kid: string;
  readonly privateKey: KeyObject;
}

export interface PqSigner {
  readonly kid: string;
  /** Semilla ML-DSA-65 de 32 bytes. */
  readonly seed: Uint8Array;
}

export type JwsVerifyKey =
  | { readonly alg: "ES256"; readonly x: Uint8Array; readonly y: Uint8Array }
  | { readonly alg: "ML-DSA-65"; readonly publicKey: Uint8Array };

function header(alg: JwsAlg, kid: string, typ: string): string {
  // Orden fijo de miembros y JSON compacto: lo que producen Node y Java.
  return JSON.stringify({ alg, kid, typ });
}

function signInput(protectedB64: string, payloadB64: string): Buffer {
  return utf8(`${protectedB64}.${payloadB64}`);
}

function sign(alg: JwsAlg, es: EsSigner | undefined, pq: PqSigner | undefined, input: Buffer) {
  if (alg === "ES256") {
    if (es === undefined) return fail("INVALID_ARGUMENT");
    return es256Sign(es.privateKey, input);
  }
  if (pq === undefined) return fail("INVALID_ARGUMENT");
  return mldsa65Sign(pq.seed, input);
}

/** JWS en serialización JSON general con dos firmas: ES256 primero y después ML-DSA-65. */
export function signJwsJson(payload: Uint8Array, typ: string, es: EsSigner, pq: PqSigner): string {
  const p64 = b64uEncode(payload);
  const signatures = (
    [
      ["ES256", es.kid],
      ["ML-DSA-65", pq.kid],
    ] as const
  ).map(([alg, kid]) => {
    const prot = b64uEncode(utf8(header(alg, kid, typ)));
    return { protected: prot, signature: b64uEncode(sign(alg, es, pq, signInput(prot, p64))) };
  });
  return JSON.stringify({ payload: p64, signatures });
}

/** JWS compacto de un solo algoritmo (`classic`: ES256; `pq`: ML-DSA-65). */
export function signJwsCompact(
  alg: JwsAlg,
  payload: Uint8Array,
  typ: string,
  signer: { readonly es?: EsSigner; readonly pq?: PqSigner },
): string {
  const kid = alg === "ES256" ? signer.es?.kid : signer.pq?.kid;
  if (kid === undefined) return fail("INVALID_ARGUMENT");
  const h = b64uEncode(utf8(header(alg, kid, typ)));
  const p64 = b64uEncode(payload);
  return `${h}.${p64}.${b64uEncode(sign(alg, signer.es, signer.pq, signInput(h, p64)))}`;
}

/** JWS compacto ES256 con la firma ML-DSA-65 en el parámetro de header `pqs` (§4). */
export function signJwsCompactPqs(
  payload: Uint8Array,
  typ: string,
  es: EsSigner,
  pq: PqSigner,
): string {
  const p64 = b64uEncode(payload);
  const h0 = JSON.stringify({ alg: "ES256", kid: es.kid, typ, pqk: pq.kid });
  const pqs = mldsa65Sign(pq.seed, signInput(b64uEncode(utf8(h0)), p64));
  const h = b64uEncode(utf8(`${h0.slice(0, -1)},"pqs":"${b64uEncode(pqs)}"}`));
  return `${h}.${p64}.${b64uEncode(es256Sign(es.privateKey, signInput(h, p64)))}`;
}

// ------------------------------------------------------------------ verificar

export interface VerifyJwsOptions {
  readonly token: string;
  /** Perfil del verificador: define las firmas exigidas (`classic`, `hybrid`, `pq`). */
  readonly profile: string;
  readonly keys: (kid: string) => JwsVerifyKey | undefined;
}

export interface VerifiedJws {
  /** Algoritmos verificados, en el orden del perfil. */
  readonly algorithms: readonly JwsAlg[];
  readonly payload: Buffer;
  readonly payloadB64: string;
}

interface Entry {
  readonly alg: JwsAlg;
  readonly kid: string;
  readonly protectedB64: string;
  readonly sig: Buffer;
}

const PQS_TAIL = /^(.*),"pqs":"([A-Za-z0-9_-]+)"\}$/s;

function b64(value: unknown): Buffer {
  if (typeof value !== "string") return fail("BAD_JWS");
  try {
    return b64uDecode(value);
  } catch {
    return fail("BAD_JWS");
  }
}

function jsonOf(raw: Uint8Array): JsonValue {
  try {
    return parseStrictJsonBytes(raw);
  } catch {
    return fail("BAD_JWS");
  }
}

function isJwsAlg(x: unknown): x is JwsAlg {
  return typeof x === "string" && (JWS_ALGS as readonly string[]).includes(x);
}

function parseProtected(protectedB64: unknown): {
  h: JsonObject;
  alg: JwsAlg;
  kid: string;
  typ: string;
  raw: Buffer;
} {
  const raw = b64(protectedB64);
  const h = jsonOf(raw);
  if (!isJsonObject(h)) return fail("BAD_JWS");
  if (Object.hasOwn(h, "crit")) return fail("UNSUPPORTED_CRIT");
  const alg = h["alg"];
  if (!isJwsAlg(alg)) return fail("UNSUPPORTED_ALG");
  const kid = h["kid"];
  const typ = h["typ"];
  if (typeof kid !== "string" || typeof typ !== "string") return fail("BAD_JWS");
  return { h, alg, kid, typ, raw };
}

function registeredKey(opts: VerifyJwsOptions, kid: string, alg: JwsAlg): JwsVerifyKey {
  const key = opts.keys(kid);
  if (key === undefined) return fail("UNKNOWN_KID");
  if (key.alg !== alg) return fail("ALG_MISMATCH");
  return key;
}

function checkSig(key: JwsVerifyKey, input: Buffer, sig: Buffer): boolean {
  if (key.alg === "ES256") {
    try {
      return es256Verify(p256PublicKeyFromXY(key.x, key.y), input, sig);
    } catch {
      return false;
    }
  }
  return mldsa65Verify(key.publicKey, input, sig);
}

export function verifyJws(opts: VerifyJwsOptions): VerifiedJws {
  const required = profileSpec(opts.profile).signatureAlgs;
  const token = opts.token;
  const entries: Entry[] = [];
  let pqs: { readonly kid: string; readonly h0B64: string; readonly sig: Buffer } | undefined;
  let p64: string;
  if (token.trimStart().startsWith("{")) {
    const doc = jsonOf(utf8(token));
    if (!isJsonObject(doc)) return fail("BAD_JWS");
    const keys = Object.keys(doc);
    const sigs = doc["signatures"];
    const payload = doc["payload"];
    if (
      keys.length !== 2 ||
      typeof payload !== "string" ||
      !Array.isArray(sigs) ||
      sigs.length < 1 ||
      sigs.length > 4
    ) {
      return fail("BAD_JWS");
    }
    p64 = payload;
    b64(p64);
    const typs = new Set<string>();
    for (const s of sigs) {
      if (!isJsonObject(s) || Object.keys(s).length !== 2) return fail("BAD_JWS");
      const protectedB64 = s["protected"];
      const sigText = s["signature"];
      if (protectedB64 === undefined || sigText === undefined) return fail("BAD_JWS");
      const p = parseProtected(protectedB64);
      const sig = b64(sigText);
      typs.add(p.typ);
      entries.push({ alg: p.alg, kid: p.kid, protectedB64: String(protectedB64), sig });
    }
    if (typs.size !== 1 || new Set(entries.map((e) => e.alg)).size !== entries.length) {
      return fail("BAD_JWS");
    }
  } else {
    const parts = token.split(".");
    const [h64, payload, s64] = parts;
    if (parts.length !== 3 || h64 === undefined || payload === undefined || s64 === undefined) {
      return fail("BAD_JWS");
    }
    const p = parseProtected(h64);
    p64 = payload;
    b64(p64);
    entries.push({ alg: p.alg, kid: p.kid, protectedB64: h64, sig: b64(s64) });
    if (Object.hasOwn(p.h, "pqs")) {
      const m = PQS_TAIL.exec(p.raw.toString("utf8"));
      const pqk = p.h["pqk"];
      if (m === null || typeof pqk !== "string" || p.alg !== "ES256") return fail("BAD_JWS");
      pqs = { kid: pqk, h0B64: b64uEncode(utf8(`${m[1] ?? ""}}`)), sig: b64(m[2]) };
    }
  }
  const verified: JwsAlg[] = [];
  for (const alg of required) {
    const e = entries.find((x) => x.alg === alg);
    if (e !== undefined) {
      const key = registeredKey(opts, e.kid, alg);
      if (!checkSig(key, signInput(e.protectedB64, p64), e.sig)) return fail("INVALID_SIGNATURE");
    } else if (alg === "ML-DSA-65" && pqs !== undefined) {
      const key = registeredKey(opts, pqs.kid, alg);
      if (!checkSig(key, signInput(pqs.h0B64, p64), pqs.sig)) return fail("INVALID_SIGNATURE");
    } else {
      return fail(alg === "ML-DSA-65" ? "PQ_SIGNATURE_MISSING" : "CLASSIC_SIGNATURE_MISSING");
    }
    verified.push(alg);
  }
  return { algorithms: verified, payload: b64uDecode(p64), payloadB64: p64 };
}
