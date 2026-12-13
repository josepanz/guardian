// Credencial Bearer JWT con JWKS remota y caché (jose, vía el core). Patrón: factory que ensambla
// extractor + verifier + resolver. El `alg` sale de la JWKS, nunca del header; `typ: at+jwt`, `iss`
// y `aud` obligatorios. JWKS inaccesible = rechazo (503), nunca "aceptar". Un token con `cnf` exige
// la prueba de posesión configurada (DPoP o mTLS); sin ella se rechaza.
import { createRemoteProfileVerifier } from "../jwt-profile.js";
import { createRemoteJwksVerifier, type RemoteJwksOptions } from "../jwt.js";
import { isPqProfile, type PqProfile } from "../pq-profiles.js";
import { fail } from "../errors.js";
import { claimsResolver, type ClaimsPrincipalOptions } from "./claims.js";
import { assertConfirmation, type ConfirmationOptions } from "./confirmation.js";
import { bearerExtractor } from "./extractors.js";
import { defineCredential, type RegisteredCredential } from "./pipeline.js";

export interface JwtCredentialOptions extends RemoteJwksOptions, ClaimsPrincipalOptions {
  /** Prueba de posesión de los tokens con `cnf` (DPoP y mTLS); sin ella, esos tokens se rechazan. */
  readonly confirmation?: ConfirmationOptions;
  /**
   * Perfil criptográfico del verificador (`classic` por defecto). Con `hybrid` se exigen ES256 y
   * ML-DSA-65; con `pq`, ML-DSA-65 (spec/PQ-PROFILES §6). Fallo cerrado si el token no las trae.
   */
  readonly profile?: PqProfile;
}

export function jwtCredential(o: JwtCredentialOptions): RegisteredCredential {
  const profile = o.profile ?? "classic";
  if (!isPqProfile(profile)) fail("UNKNOWN_PROFILE");
  const verifyToken =
    profile === "classic"
      ? createRemoteJwksVerifier(o)
      : createRemoteProfileVerifier({ ...o, profile });
  return defineCredential({
    extractor: bearerExtractor,
    verifier: {
      verify: async (token, ctx) => {
        const verified = await verifyToken(token);
        await assertConfirmation(verified.claims, token, ctx, o.confirmation);
        return verified.claims;
      },
    },
    resolver: claimsResolver(o),
  });
}
