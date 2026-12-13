// Verificación de access tokens bajo un perfil criptográfico (spec/PQ-PROFILES §6 + TOKENS §1.1).
// Patrón: adapter — compone `verifyJws` (firmas exigidas por el perfil) con los chequeos de claims
// de `validateAccessClaims`. La política (perfil del verificador) decide qué firmas se exigen, no el
// emisor del token; el `alg` de cada firma sale de la JWKS (EC P-256 o AKP ML-DSA-65).
// `createRemoteProfileVerifier` agrega una JWKS remota con caché y cooldown (sin `jose`, que no
// conoce AKP): falla cerrado si la JWKS no está disponible.
import { b64uDecode } from "./bytes.js";
import { fail, GuardianError } from "./errors.js";
import { isJsonObject, parseStrictJsonBytes, type JsonObject } from "./json.js";
import { verifyJws, type JwsVerifyKey } from "./jws-hybrid.js";
import {
  ACCESS_TOKEN_TYP,
  REQUIRED_CLAIMS,
  validateAccessClaims,
  type VerifiedAccessToken,
} from "./jwt.js";
import { MLDSA65_PUBLIC_KEY_LEN } from "./mldsa.js";
import { isPqProfile, type PqProfile } from "./pq-profiles.js";

/** Miembros de un JWK público de la JWKS que interesan acá (`EC` P-256 o `AKP` ML-DSA-65). */
export interface ProfileJwk {
  readonly kid?: unknown;
  readonly kty?: unknown;
  readonly alg?: unknown;
  readonly crv?: unknown;
  readonly x?: unknown;
  readonly y?: unknown;
  readonly pub?: unknown;
}

/** Arma el resolvedor de claves de `verifyJws` desde una JWKS; ignora lo que no es ES256 ni ML-DSA-65. */
export function jwksVerifyKeys(
  jwks: readonly ProfileJwk[],
): (kid: string) => JwsVerifyKey | undefined {
  const map = new Map<string, JwsVerifyKey>();
  for (const k of jwks) {
    if (typeof k.kid !== "string" || map.has(k.kid)) continue;
    try {
      if (
        k.kty === "EC" &&
        k.crv === "P-256" &&
        k.alg === "ES256" &&
        typeof k.x === "string" &&
        typeof k.y === "string"
      ) {
        map.set(k.kid, { alg: "ES256", x: b64uDecode(k.x), y: b64uDecode(k.y) });
      } else if (k.kty === "AKP" && k.alg === "ML-DSA-65" && typeof k.pub === "string") {
        const publicKey = b64uDecode(k.pub);
        if (publicKey.length === MLDSA65_PUBLIC_KEY_LEN) {
          map.set(k.kid, { alg: "ML-DSA-65", publicKey });
        }
      }
    } catch {
      // clave ilegible: se omite (fallo cerrado: el kid queda desconocido)
    }
  }
  return (kid) => map.get(kid);
}

export interface VerifyProfileTokenOptions {
  readonly token: string;
  /** Perfil del verificador: `classic`, `hybrid` o `pq`. */
  readonly profile: string;
  readonly jwks: readonly ProfileJwk[];
  readonly issuer: string;
  readonly audience: string;
  /** Segundos Unix. */
  readonly now: number;
  readonly leeway?: number;
  /** `typ` esperado (default `at+jwt`). */
  readonly typ?: string;
  /** Claims obligatorios (default: los del access token). */
  readonly requiredClaims?: readonly string[];
}

export interface VerifiedProfileToken extends VerifiedAccessToken {
  /** Algoritmos de firma verificados, en el orden del perfil. */
  readonly algorithms: readonly string[];
}

function protectedTyp(token: string): string | undefined {
  try {
    const h = parseStrictJsonBytes(b64uDecode(token.split(".")[0] ?? ""));
    return isJsonObject(h) && typeof h.typ === "string" ? h.typ : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Verifica firmas según el perfil y después los claims; fallo cerrado con `GuardianError`. Solo
 * acepta la forma compacta (la que viaja en `Authorization` y en cookies): la serialización JSON
 * general del JWS (§3) se rechaza con `BAD_JWS`, igual que en el core Java.
 */
export function verifyTokenProfile(o: VerifyProfileTokenOptions): VerifiedProfileToken {
  if (o.token.trimStart().startsWith("{")) fail("BAD_JWS");
  const jws = verifyJws({ token: o.token, profile: o.profile, keys: jwksVerifyKeys(o.jwks) });
  if (protectedTyp(o.token) !== (o.typ ?? ACCESS_TOKEN_TYP)) fail("BAD_TYP");
  let payload: unknown;
  try {
    payload = parseStrictJsonBytes(jws.payload);
  } catch {
    return fail("BAD_FORMAT");
  }
  if (!isJsonObject(payload)) return fail("BAD_FORMAT");
  const claims: JsonObject = payload;
  const v = validateAccessClaims(claims, o, o.requiredClaims ?? REQUIRED_CLAIMS);
  return { ...v, algorithms: jws.algorithms };
}

// ------------------------------------------------------------------ JWKS remota

export interface RemoteProfileOptions {
  readonly jwksUri: string;
  readonly issuer: string;
  readonly audience: string;
  readonly profile: PqProfile;
  readonly leewaySeconds?: number;
  readonly cacheMaxAgeMs?: number;
  readonly cooldownMs?: number;
  readonly timeoutMs?: number;
  /** Solo para pruebas locales: permite `http:`. */
  readonly allowInsecureHttp?: boolean;
  /** Reloj en ms (inyectable en tests). */
  readonly clock?: () => number;
}

/** Verificador con JWKS remota (caché y cooldown) para los perfiles `hybrid` y `pq`. */
export function createRemoteProfileVerifier(
  o: RemoteProfileOptions,
): (token: string) => Promise<VerifiedProfileToken> {
  const url = new URL(o.jwksUri);
  if (url.protocol !== "https:" && !(o.allowInsecureHttp === true && url.protocol === "http:")) {
    fail("INSECURE_JWKS_URI");
  }
  if (!isPqProfile(o.profile)) fail("UNKNOWN_PROFILE");
  const ttl = o.cacheMaxAgeMs ?? 600_000;
  const cooldown = o.cooldownMs ?? 30_000;
  const clock = o.clock ?? Date.now;
  let cached: readonly ProfileJwk[] | undefined;
  let fetchedAt = 0;
  let lastAttempt = Number.NEGATIVE_INFINITY;
  let inflight: Promise<void> | undefined;

  async function refresh(): Promise<void> {
    lastAttempt = clock();
    try {
      const res = await fetch(url, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(o.timeoutMs ?? 5_000),
      });
      if (!res.ok) return;
      const doc: unknown = await res.json();
      const keys = isJsonObject(doc) ? doc.keys : undefined;
      if (Array.isArray(keys)) {
        cached = (keys as unknown[]).filter(
          (k): k is ProfileJwk => typeof k === "object" && k !== null && !Array.isArray(k),
        );
        fetchedAt = clock();
      }
    } catch {
      // se conservan las claves previas (públicas); el cooldown evita ráfagas
    }
  }

  async function keys(kids: readonly string[]): Promise<readonly ProfileJwk[]> {
    const now = clock();
    const stale = cached === undefined || now - fetchedAt >= ttl;
    const known = cached;
    const unknown = known !== undefined && kids.some((kid) => !known.some((k) => k.kid === kid));
    if ((stale || unknown) && now - lastAttempt >= cooldown) {
      inflight ??= refresh().finally(() => {
        inflight = undefined;
      });
      await inflight;
    }
    if (cached === undefined) throw new GuardianError("JWKS_UNAVAILABLE");
    return cached;
  }

  return async (token) => {
    const jwks = await keys(peekKids(token));
    return verifyTokenProfile({
      token,
      profile: o.profile,
      jwks,
      issuer: o.issuer,
      audience: o.audience,
      now: Math.floor(clock() / 1000),
      leeway: o.leewaySeconds ?? 0,
    });
  };
}

/** `kid` (y `pqk` si hay) del header, sin verificar: solo para decidir si refrescar la JWKS. */
function peekKids(token: string): string[] {
  try {
    const h = parseStrictJsonBytes(b64uDecode(token.split(".")[0] ?? ""));
    if (!isJsonObject(h)) return [];
    return [h.kid, h.pqk].filter((x): x is string => typeof x === "string");
  } catch {
    return [];
  }
}
