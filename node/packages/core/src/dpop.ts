// DPoP (RFC 9449): verificación de la prueba de posesión. Patrón: verificador puro — valida la
// firma con la JWK del propio header, `htm`/`htu`, antigüedad (`iat`), `ath` y calcula el
// thumbprint (`jkt`) para el claim `cnf`. El anti-replay (`jti` de un solo uso) es del llamador,
// que tiene el store compartido. Del lado del cliente, `createDpopSigner` firma las pruebas.
import {
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from "node:crypto";
import { b64uDecode, b64uEncode, utf8 } from "./bytes.js";
import { fail } from "./errors.js";
import { jwkThumbprint } from "./gkb.js";
import { isJsonObject, parseStrictJsonBytes } from "./json.js";
import { sha256B64u } from "./oauth.js";
import { verifySignature, type PublicJwk } from "./jwt.js";

export const DPOP_TYP = "dpop+jwt";
const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k"];

export interface VerifyDpopOptions {
  readonly proof: string;
  /** Método HTTP del request. */
  readonly method: string;
  /** URL absoluta del endpoint (sin query ni fragmento). */
  readonly url: string;
  /** Segundos Unix. */
  readonly now: number;
  /** Antigüedad máxima aceptada de `iat`, y tolerancia a futuro (default 60). */
  readonly maxAgeSeconds?: number;
  /** Access token presentado: exige `ath` correcto. */
  readonly accessToken?: string;
}

export interface VerifiedDpop {
  readonly jkt: string;
  readonly jti: string;
  readonly iat: number;
}

function normalizeHtu(raw: string): string {
  const u = new URL(raw);
  return `${u.protocol}//${u.host}${u.pathname}`;
}

/** Verifica una prueba DPoP; lanza `GuardianError` con un código estable si no es válida. */
export function verifyDpopProof(o: VerifyDpopOptions): VerifiedDpop {
  const parts = o.proof.split(".");
  const [h, p, s] = parts;
  if (parts.length !== 3 || h === undefined || p === undefined || s === undefined) {
    return fail("DPOP_BAD_FORMAT");
  }
  let header: unknown;
  let payload: unknown;
  let sig: Buffer;
  try {
    header = parseStrictJsonBytes(b64uDecode(h));
    payload = parseStrictJsonBytes(b64uDecode(p));
    sig = b64uDecode(s);
  } catch {
    return fail("DPOP_BAD_FORMAT");
  }
  if (!isJsonObject(header) || !isJsonObject(payload)) return fail("DPOP_BAD_FORMAT");
  if (header.typ !== DPOP_TYP) fail("DPOP_BAD_TYP");
  if (header.alg !== "ES256" && header.alg !== "EdDSA") fail("DPOP_BAD_ALG");
  const jwk = header.jwk;
  if (!isJsonObject(jwk) || PRIVATE_MEMBERS.some((m) => Object.hasOwn(jwk, m))) {
    return fail("DPOP_BAD_JWK");
  }
  const { kty, crv, x, y } = jwk;
  if (typeof kty !== "string" || typeof x !== "string") return fail("DPOP_BAD_JWK");
  const ecKey = {
    kty,
    x,
    ...(typeof crv === "string" ? { crv } : {}),
    ...(typeof y === "string" ? { y } : {}),
  };
  try {
    createPublicKey({ key: ecKey, format: "jwk" });
  } catch {
    return fail("DPOP_BAD_JWK");
  }
  const verifyKey: PublicJwk = { ...ecKey, kid: "dpop", alg: header.alg };
  if (!verifySignature(verifyKey, utf8(`${h}.${p}`), sig)) fail("DPOP_INVALID_SIGNATURE");

  if (payload.htm !== o.method.toUpperCase()) fail("DPOP_BAD_HTM");
  if (typeof payload.htu !== "string" || safeHtu(payload.htu) !== normalizeHtu(o.url)) {
    fail("DPOP_BAD_HTU");
  }
  const { iat, jti } = payload;
  if (typeof iat !== "number" || !Number.isInteger(iat) || typeof jti !== "string" || jti === "") {
    return fail("DPOP_BAD_CLAIMS");
  }
  const window = o.maxAgeSeconds ?? 60;
  if (iat > o.now + window || o.now - iat > window) fail("DPOP_STALE");
  if (o.accessToken !== undefined && payload.ath !== sha256B64u(o.accessToken)) {
    fail("DPOP_BAD_ATH");
  }
  return { jkt: jwkThumbprint(ecKey).thumbprint, jti, iat };
}

function safeHtu(raw: string): string {
  try {
    return normalizeHtu(raw);
  } catch {
    return fail("DPOP_BAD_HTU");
  }
}

export interface DpopProofInput {
  /** Método HTTP en mayúsculas. */
  readonly htm: string;
  /** URL absoluta del endpoint, sin query ni fragmento. */
  readonly htu: string;
  /** Nonce que pidió el servidor (`DPoP-Nonce`), si lo pidió. */
  readonly nonce?: string;
  /** SHA-256 base64url del access token, para requests a recursos. */
  readonly ath?: string;
}

/**
 * Firmante de pruebas DPoP del cliente. Patrón: strategy — `createDpopSigner` es la implementación por
 * defecto (ES256 en memoria); una app con la clave en hardware (Keystore / Secure Enclave) implementa
 * esta misma interfaz. La clave privada nunca sale del firmante.
 */
export interface DpopSigner {
  /** Thumbprint JWK (RFC 7638) de la clave pública: el `cnf.jkt` que llevará el token. */
  readonly jkt: string;
  /** Firma una prueba nueva (jti aleatorio, iat actual). */
  proof(input: DpopProofInput): Promise<string>;
}

export interface CreateDpopSignerOptions {
  /** Clave privada EC P-256; sin ella se genera una efímera (vive lo que vive el proceso). */
  readonly privateKey?: KeyObject;
  /** Reloj en segundos Unix (pruebas). */
  readonly now?: () => number;
}

/** Firmante DPoP ES256 (P-256). Lanza `DPOP_KEY_NOT_P256` con otra clave. */
export function createDpopSigner(o: CreateDpopSignerOptions = {}): DpopSigner {
  const privateKey = o.privateKey ?? generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  if (
    privateKey.type !== "private" ||
    privateKey.asymmetricKeyType !== "ec" ||
    privateKey.asymmetricKeyDetails?.namedCurve !== "prime256v1"
  ) {
    return fail("DPOP_KEY_NOT_P256");
  }
  const pub = createPublicKey(privateKey).export({ format: "jwk" });
  const jwk = { kty: "EC", crv: "P-256", x: String(pub.x), y: String(pub.y) };
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const header = b64uEncode(utf8(JSON.stringify({ typ: DPOP_TYP, alg: "ES256", jwk })));
  return {
    jkt: jwkThumbprint(jwk).thumbprint,
    proof: (input) => {
      const payload = {
        htm: input.htm,
        htu: input.htu,
        iat: now(),
        jti: b64uEncode(randomBytes(16)),
        ...(input.nonce === undefined ? {} : { nonce: input.nonce }),
        ...(input.ath === undefined ? {} : { ath: input.ath }),
      };
      const signingInput = `${header}.${b64uEncode(utf8(JSON.stringify(payload)))}`;
      const sig = sign("sha256", utf8(signingInput), {
        key: privateKey,
        dsaEncoding: "ieee-p1363",
      });
      return Promise.resolve(`${signingInput}.${b64uEncode(sig)}`);
    },
  };
}
