// GRS-1: firma de requests HTTP con anti-replay (spec/GRS-1.md).
// Patrón: template method — verify() fija el orden obligatorio (parseo → kid → skew → firma → nonce)
// y delega la firma en una strategy por esquema (HMAC / ES256 / Ed25519 / ML-DSA-65). La firma se verifica
// ANTES de consumir el nonce, para que una firma inválida no queme nonces ajenos.
import { randomBytes, type KeyObject } from "node:crypto";
import {
  b62ToBytes,
  b64uDecode,
  b64uEncode,
  concat,
  ctEqual,
  hasControl,
  isInt,
  lp,
  toHex,
  utf8,
} from "./bytes.js";
import {
  ed25519PublicKeyFromRaw,
  ed25519Sign,
  ed25519Verify,
  es256Sign,
  es256Verify,
  p256PublicKeyFromXY,
} from "./asym.js";
import { fail, GuardianError } from "./errors.js";
import { mldsa65Sign, mldsa65SignDeterministic, mldsa65Verify } from "./mldsa.js";
import type { KeyDeriver } from "./gkd.js";
import { hkdfExpand, hmacSha256 } from "./hkdf.js";
import type { NonceStore } from "./nonce-store.js";
import { createHash } from "node:crypto";

export type GrsScheme = "GRS1-HMAC-SHA256" | "GRS1-ES256" | "GRS1-ED25519" | "GRS1-MLDSA65";
export type GrsAlg = "hmac" | "es256" | "ed25519" | "mldsa65";

/** Contexto de dominio de ML-DSA para GRS-1 (spec/PQ-PROFILES §8). */
const MLDSA_CONTEXT = Buffer.from("GRS1-MLDSA65", "utf8");
const SIGNATURE_LEN: Readonly<Record<GrsAlg, number>> = {
  hmac: 32,
  es256: 64,
  ed25519: 64,
  mldsa65: 3309,
};

const SCHEMES: Readonly<Record<GrsScheme, GrsAlg>> = {
  "GRS1-HMAC-SHA256": "hmac",
  "GRS1-ES256": "es256",
  "GRS1-ED25519": "ed25519",
  "GRS1-MLDSA65": "mldsa65",
};

const SCHEME_OF_ALG: Readonly<Record<GrsAlg, GrsScheme>> = {
  hmac: "GRS1-HMAC-SHA256",
  es256: "GRS1-ES256",
  ed25519: "GRS1-ED25519",
  mldsa65: "GRS1-MLDSA65",
};

export const DEFAULT_SKEW_SECONDS = 300;

/** `true` si es uno de los esquemas de `Authorization` de GRS-1 (§3). */
export const isGrsScheme = (s: string): s is GrsScheme => Object.hasOwn(SCHEMES, s);

export interface GrsRequest {
  readonly method: string;
  /** Request-target tal como llega: `/ruta?query`. */
  readonly target: string;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: Uint8Array;
}

/** Clave de verificación registrada para un `kid`. El algoritmo sale de acá, nunca del request. */
export type GrsVerifyKey =
  | { readonly alg: "hmac"; readonly key: Uint8Array }
  | { readonly alg: "es256"; readonly x: Uint8Array; readonly y: Uint8Array }
  | { readonly alg: "ed25519"; readonly publicKey: Uint8Array }
  | { readonly alg: "mldsa65"; readonly publicKey: Uint8Array };

/** Clave de firma. Las asimétricas se pasan como `KeyObject` (ver `asym.ts`). */
export type GrsSignKey =
  | { readonly alg: "hmac"; readonly key: Uint8Array }
  | { readonly alg: "es256"; readonly privateKey: KeyObject }
  | { readonly alg: "ed25519"; readonly privateKey: KeyObject }
  | { readonly alg: "mldsa65"; readonly seed: Uint8Array };

export type GrsKeyResolver = (kid: string) => GrsVerifyKey | undefined;

// ------------------------------------------------------------------ canonicalización

const UNRESERVED = /[A-Za-z0-9\-._~]/;

function pctDecode(s: string): Buffer {
  const raw = utf8(s);
  const out: number[] = [];
  for (let k = 0; k < raw.length;) {
    const c = raw[k] ?? 0;
    if (c === 0x25) {
      const h = raw.subarray(k + 1, k + 3).toString("latin1");
      if (h.length !== 2 || !/^[0-9A-Fa-f]{2}$/.test(h)) return fail("BAD_PERCENT_ENCODING");
      out.push(parseInt(h, 16));
      k += 3;
    } else {
      out.push(c);
      k += 1;
    }
  }
  return Buffer.from(out);
}

function pctEncode(b: Uint8Array): string {
  let out = "";
  for (const c of b) {
    const ch = String.fromCharCode(c);
    out +=
      c < 0x80 && UNRESERVED.test(ch) ? ch : `%${c.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

const normalize = (s: string): string => pctEncode(pctDecode(s));

export function canonicalPath(path: string): string {
  if (typeof path !== "string" || !path.startsWith("/") || hasControl(path) || path.includes("#")) {
    return fail("BAD_PATH");
  }
  return path.split("/").map(normalize).join("/");
}

export function canonicalQuery(query: string): string {
  if (hasControl(query) || query.includes("#")) return fail("BAD_QUERY");
  const pairs: [string, string][] = [];
  for (const pair of query.split("&")) {
    if (pair === "") continue;
    const eq = pair.indexOf("=");
    const name = eq < 0 ? pair : pair.slice(0, eq);
    const value = eq < 0 ? "" : pair.slice(eq + 1);
    pairs.push([normalize(name), normalize(value)]);
  }
  // Orden ESTABLE por nombre: los valores de una clave repetida conservan su orden de aparición
  // (el orden relativo de valores repetidos queda firmado; ver spec/GRS-1.md §2.2).
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return pairs.map(([n, v]) => `${n}=${v}`).join("&");
}

/** Arma el canonical (§2). LF entre componentes y ninguno puede contener LF. */
export function canonicalRequest(
  req: GrsRequest,
  signedHeaders: readonly string[],
  ts: string,
  nonce: string,
): string {
  const method = req.method.toUpperCase();
  if (!/^[A-Z]+$/.test(method)) fail("BAD_METHOD");
  const q = req.target.indexOf("?");
  const path = q < 0 ? req.target : req.target.slice(0, q);
  const query = q < 0 ? "" : req.target.slice(q + 1);
  if (!signedHeaders.includes("host")) fail("HOST_NOT_SIGNED");
  const lines: string[] = [];
  for (const name of signedHeaders) {
    const found = req.headers.filter(([n]) => n.toLowerCase() === name);
    const first = found[0];
    if (first === undefined) return fail("MISSING_SIGNED_HEADER");
    if (found.length > 1) fail("DUPLICATE_SIGNED_HEADER");
    const value = trimSpTab(first[1]);
    if (/[\x00-\x1f\x7f]/.test(value)) fail("BAD_HEADER_VALUE");
    lines.push(`${name}:${value}`);
  }
  const bodyHash = createHash("sha256").update(req.body).digest("hex");
  return [
    "GRS1",
    method,
    canonicalPath(path),
    canonicalQuery(query),
    lines.join("\n"),
    ts,
    nonce,
    bodyHash,
  ].join("\n");
}

// ------------------------------------------------------------------ claves HMAC

/** Webhook: `K_sig = SK("webhook", v, ["tenant:<t>","endpoint:<e>"])`. */
export function webhookSigningKey(
  ring: KeyDeriver,
  version: number,
  tenant: string,
  endpoint: string,
): Buffer {
  return ring.derive("webhook", version, [`tenant:${tenant}`, `endpoint:${endpoint}`], "issue");
}

/**
 * Credencial GAK-1: el cliente solo conoce el `secret` (b62). `K_sig = HKDF-Expand(M, "grs1" ‖
 * LP("apikey-hmac"), 32)` con `M` = el secreto como 32 bytes big-endian (§4).
 */
export function apiKeySigningKey(secretB62: string): Buffer {
  const m = b62ToBytes(secretB62, 32);
  try {
    return hkdfExpand(m, concat(utf8("grs1"), lp("apikey-hmac")), 32);
  } finally {
    m.fill(0);
  }
}

// ------------------------------------------------------------------ Authorization

export interface ParsedAuthorization {
  readonly scheme: GrsScheme;
  readonly alg: GrsAlg;
  readonly kid: string;
  readonly ts: string;
  readonly nonce: string;
  readonly headerNames: readonly string[];
  readonly signature: Buffer;
}

export function parseAuthorization(header: string): ParsedAuthorization {
  const sp = header.indexOf(" ");
  const scheme = sp < 0 ? header : header.slice(0, sp);
  if (sp < 0 || !Object.hasOwn(SCHEMES, scheme)) return fail("UNSUPPORTED_SCHEME");
  const alg = SCHEMES[scheme as GrsScheme];
  const params = new Map<string, string>();
  for (const part of header.slice(sp + 1).split(",")) {
    const eq = part.indexOf("=");
    const k = eq < 0 ? part : part.slice(0, eq);
    if (eq < 0 || params.has(k) || !["kid", "ts", "nonce", "headers", "sig"].includes(k)) {
      return fail("BAD_AUTHORIZATION");
    }
    params.set(k, part.slice(eq + 1));
  }
  const kid = params.get("kid");
  const ts = params.get("ts");
  const nonce = params.get("nonce");
  const headers = params.get("headers");
  const sig = params.get("sig");
  if (
    params.size !== 5 ||
    kid === undefined ||
    ts === undefined ||
    nonce === undefined ||
    headers === undefined ||
    sig === undefined
  ) {
    return fail("BAD_AUTHORIZATION");
  }
  if (!/^[A-Za-z0-9._~-]{1,64}$/.test(kid)) fail("BAD_AUTHORIZATION");
  if (!/^(0|[1-9][0-9]{0,11})$/.test(ts)) fail("BAD_TS");
  try {
    if (b64uDecode(nonce).length !== 16) fail("BAD_NONCE");
  } catch {
    fail("BAD_NONCE");
  }
  const names = headers.split(";");
  if (
    !names.every((n) => /^[a-z0-9-]+$/.test(n)) ||
    new Set(names).size !== names.length ||
    !names.includes("host")
  ) {
    fail("BAD_SIGNED_HEADERS");
  }
  let signature: Buffer;
  try {
    signature = b64uDecode(sig);
  } catch {
    return fail("BAD_SIGNATURE_FORMAT");
  }
  if (signature.length !== SIGNATURE_LEN[alg]) fail("BAD_SIGNATURE_FORMAT");
  return {
    scheme: scheme as GrsScheme,
    alg,
    kid,
    ts,
    nonce,
    headerNames: names,
    signature,
  };
}

// ------------------------------------------------------------------ firmar

export interface SignRequestOptions {
  readonly kid: string;
  readonly key: GrsSignKey;
  readonly request: GrsRequest;
  /** Nombres en minúscula; MUST incluir `host`. */
  readonly signedHeaders: readonly string[];
  /** Segundos Unix. */
  readonly ts: number;
}

export interface SignedRequest {
  readonly authorization: string;
  readonly canonical: string;
  readonly nonce: string;
  readonly signature: string;
}

function signCanonical(key: GrsSignKey, canonical: string, deterministic: boolean): Uint8Array {
  const msg = utf8(canonical);
  switch (key.alg) {
    case "hmac":
      return hmacSha256(key.key, msg);
    case "es256":
      return es256Sign(key.privateKey, msg);
    case "ed25519":
      return ed25519Sign(key.privateKey, msg);
    case "mldsa65":
      return deterministic
        ? mldsa65SignDeterministic(key.seed, msg, MLDSA_CONTEXT)
        : mldsa65Sign(key.seed, msg, MLDSA_CONTEXT);
  }
}

/**
 * Variante con nonce inyectado (y ML-DSA determinista): solo para vectores (no se reexporta).
 * Las firmas ML-DSA de producción son aleatorias; nunca se comparan bytes.
 */
export function signRequestWithNonce(
  opts: SignRequestOptions,
  nonceBytes: Uint8Array,
  deterministic = false,
): SignedRequest {
  if (!/^[A-Za-z0-9._~-]{1,64}$/.test(opts.kid)) fail("BAD_AUTHORIZATION");
  if (!isInt(opts.ts) || opts.ts < 0) fail("BAD_TS");
  const ts = String(opts.ts);
  const nonce = b64uEncode(nonceBytes);
  const canonical = canonicalRequest(opts.request, opts.signedHeaders, ts, nonce);
  const signature = b64uEncode(signCanonical(opts.key, canonical, deterministic));
  const authorization =
    `${SCHEME_OF_ALG[opts.key.alg]} kid=${opts.kid},ts=${ts},nonce=${nonce},` +
    `headers=${opts.signedHeaders.join(";")},sig=${signature}`;
  return { authorization, canonical, nonce, signature };
}

/** Firma un request con un nonce de 16 bytes de CSPRNG. */
export function signRequest(opts: SignRequestOptions): SignedRequest {
  return signRequestWithNonce(opts, randomBytes(16));
}

// ------------------------------------------------------------------ verificar

export interface VerifyRequestOptions {
  readonly request: GrsRequest;
  readonly authorization: string;
  readonly keys: GrsKeyResolver;
  /** Segundos Unix. */
  readonly now: number;
  readonly skewSeconds?: number;
}

export interface VerifiedRequest {
  readonly kid: string;
  readonly nonce: string;
}

function verifyWithKey(key: GrsVerifyKey, msg: Buffer, sig: Buffer): boolean {
  switch (key.alg) {
    case "hmac":
      return ctEqual(hmacSha256(key.key, msg), sig);
    case "ed25519":
      try {
        return ed25519Verify(ed25519PublicKeyFromRaw(key.publicKey), msg, sig);
      } catch {
        return false;
      }
    case "es256":
      try {
        return es256Verify(p256PublicKeyFromXY(key.x, key.y), msg, sig);
      } catch {
        return false;
      }
    case "mldsa65":
      return mldsa65Verify(key.publicKey, msg, sig, MLDSA_CONTEXT);
  }
}

/**
 * Pasos 2-4 de §5. El canonical es un thunk: se arma recién después del kid, el esquema y el skew,
 * así un header firmado ausente no se adelanta a `UNKNOWN_KID` (orden obligatorio).
 */
function checkSignature(
  p: Pick<ParsedAuthorization, "alg" | "kid" | "ts" | "nonce" | "signature">,
  canonical: () => string,
  opts: Pick<VerifyRequestOptions, "keys" | "now" | "skewSeconds">,
): VerifiedRequest {
  const key = opts.keys(p.kid);
  if (key === undefined) return fail("UNKNOWN_KID");
  if (key.alg !== p.alg) fail("ALG_MISMATCH");
  const skew = opts.skewSeconds ?? DEFAULT_SKEW_SECONDS;
  if (Math.abs(opts.now - Number(p.ts)) > skew) fail("TS_OUT_OF_SKEW");
  if (!verifyWithKey(key, utf8(canonical()), p.signature)) fail("INVALID_SIGNATURE");
  return { kid: p.kid, nonce: p.nonce };
}

/** Pasos 1-4 de §5 (sin tocar el store de nonces). */
export function verifyRequestSignature(opts: VerifyRequestOptions): VerifiedRequest {
  const p = parseAuthorization(opts.authorization);
  return checkSignature(
    p,
    () => canonicalRequest(opts.request, p.headerNames, p.ts, p.nonce),
    opts,
  );
}

export interface CanonicalParts {
  readonly method: string;
  readonly ts: string;
  readonly nonce: string;
  readonly signedHeaders: readonly string[];
}

/**
 * Parte un canonical ya armado (CREDENTIAL-VERIFY §3.2): `GRS1`, método, ruta, query, headers
 * firmados, `ts`, `nonce` y hash del cuerpo. La descomposición es única porque ningún componente
 * contiene LF (GRS-1 §2). Rechaza con `BAD_CANONICAL`.
 */
export function parseGrsCanonical(canonical: string): CanonicalParts {
  const parts = canonical.split("\n");
  const method = parts[1] ?? "";
  const path = parts[2] ?? "";
  const headers = parts.slice(4, -3);
  const ts = parts.at(-3) ?? "";
  const nonce = parts.at(-2) ?? "";
  const bodyHash = parts.at(-1) ?? "";
  if (
    parts.length < 8 ||
    parts[0] !== "GRS1" ||
    !/^[A-Z]+$/.test(method) ||
    !path.startsWith("/")
  ) {
    return fail("BAD_CANONICAL");
  }
  const names = headers.map((line) => {
    const colon = line.indexOf(":");
    const name = colon < 0 ? "" : line.slice(0, colon);
    return /^[a-z0-9-]+$/.test(name) ? name : fail("BAD_CANONICAL");
  });
  if (
    !names.includes("host") ||
    !/^(0|[1-9][0-9]{0,11})$/.test(ts) ||
    !/^[0-9a-f]{64}$/.test(bodyHash)
  ) {
    return fail("BAD_CANONICAL");
  }
  try {
    if (b64uDecode(nonce).length !== 16) return fail("BAD_CANONICAL");
  } catch {
    return fail("BAD_CANONICAL");
  }
  return { method, ts, nonce, signedHeaders: names };
}

export interface VerifyCanonicalOptions {
  readonly scheme: string;
  readonly kid: string;
  /** Request canónico armado por quien recibió la request (GRS-1 §2). */
  readonly canonical: string;
  /** Firma en b64u. */
  readonly signature: string;
  readonly keys: GrsKeyResolver;
  readonly now: number;
  readonly skewSeconds?: number;
}

/**
 * Pasos 1-4 de GRS-1 §5 a partir de los insumos (canonical, kid, esquema y firma) en vez de la
 * request completa (CREDENTIAL-VERIFY §4). `ts` y `nonce` salen del canonical.
 */
export function verifyCanonicalSignature(o: VerifyCanonicalOptions): VerifiedRequest {
  const parts = parseGrsCanonical(o.canonical);
  if (!/^[A-Za-z0-9._~-]{1,64}$/.test(o.kid)) fail("BAD_AUTHORIZATION");
  if (!Object.hasOwn(SCHEMES, o.scheme)) return fail("UNSUPPORTED_SCHEME");
  const alg = SCHEMES[o.scheme as GrsScheme];
  let signature: Buffer;
  try {
    signature = b64uDecode(o.signature);
  } catch {
    return fail("BAD_SIGNATURE_FORMAT");
  }
  if (signature.length !== SIGNATURE_LEN[alg]) fail("BAD_SIGNATURE_FORMAT");
  return checkSignature(
    { alg, kid: o.kid, ts: parts.ts, nonce: parts.nonce, signature },
    () => o.canonical,
    o,
  );
}

export interface VerifyAndConsumeOptions extends VerifyRequestOptions {
  readonly store: NonceStore;
}

/**
 * Verificación completa. La firma se valida primero; recién después se consume el nonce con
 * TTL = 2 × skew. Sin store (o store caído) rechaza con `STORE_UNAVAILABLE` (HTTP 503).
 */
export async function verifyRequest(opts: VerifyAndConsumeOptions): Promise<VerifiedRequest> {
  const verified = verifyRequestSignature(opts);
  const skew = opts.skewSeconds ?? DEFAULT_SKEW_SECONDS;
  let fresh: boolean;
  try {
    fresh = await opts.store.consume(`${verified.kid}:${verified.nonce}`, 2 * skew);
  } catch (cause) {
    throw new GuardianError("STORE_UNAVAILABLE", { cause });
  }
  if (!fresh) fail("REPLAYED_NONCE");
  return verified;
}

export function bodyHashHex(body: Uint8Array): string {
  return toHex(createHash("sha256").update(body).digest());
}

/** Quita SP y HTAB de los extremos en tiempo lineal (OWS de RFC 9110), sin regex con retroceso. */
function trimSpTab(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && (s.charCodeAt(start) === 0x20 || s.charCodeAt(start) === 0x09)) start++;
  while (end > start && (s.charCodeAt(end - 1) === 0x20 || s.charCodeAt(end - 1) === 0x09)) end--;
  return s.slice(start, end);
}
