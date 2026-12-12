// DPoP (RFC 9449): verificación de la prueba de posesión. Patrón: verificador puro — valida la
// firma con la JWK del propio header, `htm`/`htu`, antigüedad (`iat`), `ath` y calcula el
// thumbprint (`jkt`) para el claim `cnf`. El anti-replay (`jti` de un solo uso) es del llamador,
// que tiene el store compartido.
import { createPublicKey } from "node:crypto";
import { b64uDecode, utf8 } from "./bytes.js";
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
