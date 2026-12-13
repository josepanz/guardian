// Reglas de validación de un emisor de confianza (`TrustedIssuer`, token exchange y jwt-bearer).
// Patrón: validador puro con razones cerradas (nombres de campo, nunca valores).
//  - la JWKS es la REGISTRADA (el servidor no hace fetch remoto: sin SSRF): solo claves públicas
//    ES256 (P-256), EdDSA (Ed25519) o RS256 (RSA >= 2048 bits), con `kid` único; una parte privada
//    o una clave simétrica se rechaza;
//  - cada algoritmo permitido debe tener al menos una clave compatible (sin esto no verifica nada);
//  - audiencias: al menos una (sin ellas el emisor no sirve: fallo cerrado);
//  - claims exigidos y mapeo: solo nombres de claim de un alfabeto seguro.
import { b64uDecode, GuardianError } from "@josepanz/guardian-core";
import { parsePublicJwk, sanitizePublicJwk } from "../api-clients/signed-keys";
import { isValidAudience, isValidRedirectUri } from "./oauth-client-rules";

export const ISSUER_ALGS = ["ES256", "EdDSA", "RS256"] as const;
export type IssuerAlg = (typeof ISSUER_ALGS)[number];

const CLAIM_NAME = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
const MAPPING_KEYS = ["email", "name", "emailVerified"] as const;
const MIN_RSA_BYTES = 256;
const MAX_KEYS = 10;

export interface IssuerDraft {
  readonly issuer: string;
  readonly jwks: unknown;
  readonly allowedAlgs: readonly string[];
  readonly allowedAudiences: readonly string[];
  readonly subjectClaim: string;
  readonly requiredClaims: unknown;
  readonly claimMapping: unknown;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Emisor (`iss`): URL absoluta https (http a loopback fuera de producción), sin query ni fragmento. */
export function isValidIssuer(raw: string, isProduction: boolean): boolean {
  if (raw.length > 512 || raw.includes("?") || raw.includes("#")) return false;
  return isValidRedirectUri(raw, isProduction);
}

function keyAlg(jwk: Record<string, string>): IssuerAlg | undefined {
  try {
    if (jwk.kty === "RSA") {
      return jwk.n !== undefined && jwk.e !== undefined && b64uDecode(jwk.n).length >= MIN_RSA_BYTES
        ? "RS256"
        : undefined;
    }
    const { alg } = parsePublicJwk(jwk);
    return alg === "ML-DSA-65" ? undefined : alg;
  } catch {
    return undefined;
  }
}

export interface SanitizedJwks {
  readonly keys: readonly Record<string, string>[];
  readonly algs: ReadonlySet<IssuerAlg>;
}

/** JWKS pública saneada, o `undefined` si algo no cumple (una sola clave mala invalida el juego). */
export function sanitizeJwks(raw: unknown): SanitizedJwks | undefined {
  if (!isRecord(raw) || !Array.isArray(raw.keys)) return undefined;
  const list = raw.keys as unknown[];
  if (list.length === 0 || list.length > MAX_KEYS) return undefined;
  const keys: Record<string, string>[] = [];
  const algs = new Set<IssuerAlg>();
  const kids = new Set<string>();
  for (const k of list) {
    let clean: Record<string, string>;
    try {
      clean = sanitizePublicJwk(k);
    } catch (e) {
      if (e instanceof GuardianError) return undefined;
      throw e;
    }
    const alg = keyAlg(clean);
    const kid = clean.kid;
    if (alg === undefined || kid === undefined || kid.length === 0 || kid.length > 64) {
      return undefined;
    }
    if (kids.has(kid)) return undefined;
    kids.add(kid);
    algs.add(alg);
    keys.push(clean);
  }
  return { keys, algs };
}

const stringList = (v: unknown, max: number, ok: (s: string) => boolean): v is string[] =>
  Array.isArray(v) && v.length <= max && v.every((s) => typeof s === "string" && ok(s));

export function issuerProblems(
  d: IssuerDraft,
  ctx: { readonly isProduction: boolean },
): { problems: string[]; jwks?: SanitizedJwks } {
  const problems: string[] = [];
  if (!isValidIssuer(d.issuer, ctx.isProduction)) problems.push("issuer");
  const jwks = sanitizeJwks(d.jwks);
  if (jwks === undefined) problems.push("jwks");
  const algs = d.allowedAlgs;
  if (
    algs.length === 0 ||
    new Set(algs).size !== algs.length ||
    algs.some((a) => !(ISSUER_ALGS as readonly string[]).includes(a)) ||
    (jwks !== undefined && algs.some((a) => !jwks.algs.has(a as IssuerAlg)))
  ) {
    problems.push("allowedAlgs");
  }
  const auds = d.allowedAudiences;
  if (
    auds.length === 0 ||
    auds.length > 20 ||
    new Set(auds).size !== auds.length ||
    !auds.every(isValidAudience)
  ) {
    problems.push("allowedAudiences");
  }
  if (!CLAIM_NAME.test(d.subjectClaim)) problems.push("subjectClaim");
  if (!requiredClaimsValid(d.requiredClaims)) problems.push("requiredClaims");
  if (!mappingValid(d.claimMapping)) problems.push("claimMapping");
  return { problems, ...(jwks === undefined ? {} : { jwks }) };
}

export function requiredClaimsValid(v: unknown): boolean {
  if (!isRecord(v)) return false;
  const entries = Object.entries(v);
  return (
    entries.length <= 20 &&
    entries.every(
      ([name, accepted]) =>
        CLAIM_NAME.test(name) &&
        (typeof accepted === "string"
          ? accepted.length > 0 && accepted.length <= 256
          : stringList(accepted, 20, (s) => s.length > 0 && s.length <= 256) &&
            accepted.length > 0),
    )
  );
}

export function mappingValid(v: unknown): boolean {
  if (!isRecord(v)) return false;
  return Object.entries(v).every(
    ([k, claim]) =>
      (MAPPING_KEYS as readonly string[]).includes(k) &&
      typeof claim === "string" &&
      CLAIM_NAME.test(claim),
  );
}
