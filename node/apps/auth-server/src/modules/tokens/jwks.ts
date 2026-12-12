// JWKS de terceros (IdP, emisores de confianza) a `PublicJwk[]`. Patrón: parser defensivo — acepta
// solo claves públicas con `kid`; si falta `alg` lo infiere de `kty`/`crv` (nunca del token que se
// verifica); descarta claves simétricas o con parte privada.
import type { PublicJwk } from "@josepanz/guardian-core";
import { toPublicJwk } from "../clients/client-auth.service";

function inferAlg(rec: Readonly<Record<string, unknown>>): string | undefined {
  if (typeof rec.alg === "string") return rec.alg;
  if (rec.kty === "RSA") return "RS256";
  if (rec.kty === "EC" && rec.crv === "P-256") return "ES256";
  if (rec.kty === "OKP" && rec.crv === "Ed25519") return "EdDSA";
  return undefined;
}

export function publicJwksFrom(set: unknown): PublicJwk[] {
  const keys =
    typeof set === "object" && set !== null && !Array.isArray(set)
      ? (set as { keys?: unknown }).keys
      : undefined;
  if (!Array.isArray(keys)) return [];
  const out: PublicJwk[] = [];
  for (const k of keys as unknown[]) {
    if (typeof k !== "object" || k === null || Array.isArray(k)) continue;
    const rec = k as Readonly<Record<string, unknown>>;
    const alg = inferAlg(rec);
    if (typeof rec.kid !== "string" || alg === undefined) continue;
    const jwk = toPublicJwk(rec, rec.kid, alg);
    if (jwk !== undefined) out.push(jwk);
  }
  return out;
}
