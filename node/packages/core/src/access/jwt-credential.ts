// Credencial Bearer JWT con JWKS remota y caché (jose, vía el core). Patrón: factory que ensambla
// extractor + verifier + resolver. El `alg` sale de la JWKS, nunca del header; `typ: at+jwt`, `iss`
// y `aud` obligatorios. JWKS inaccesible = rechazo (503), nunca "aceptar". Un token con `cnf` exige
// la prueba de posesión configurada (DPoP o mTLS); sin ella se rechaza.
import { createRemoteJwksVerifier, type RemoteJwksOptions } from "../jwt.js";
import { claimsResolver, type ClaimsPrincipalOptions } from "./claims.js";
import { assertConfirmation, type ConfirmationOptions } from "./confirmation.js";
import { bearerExtractor } from "./extractors.js";
import { defineCredential, type RegisteredCredential } from "./pipeline.js";

export interface JwtCredentialOptions extends RemoteJwksOptions, ClaimsPrincipalOptions {
  /** Prueba de posesión de los tokens con `cnf` (DPoP y mTLS); sin ella, esos tokens se rechazan. */
  readonly confirmation?: ConfirmationOptions;
}

export function jwtCredential(o: JwtCredentialOptions): RegisteredCredential {
  const verifyToken = createRemoteJwksVerifier(o);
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
