// Credencial Bearer JWT con JWKS remota y caché (jose, vía el core). Patrón: factory que ensambla
// extractor + verifier + resolver. El `alg` sale de la JWKS, nunca del header; `typ: at+jwt`, `iss`
// y `aud` obligatorios. JWKS inaccesible = rechazo (503), nunca "aceptar".
import { createRemoteJwksVerifier, type RemoteJwksOptions } from "../jwt.js";
import { assertUnbound, claimsResolver, type ClaimsPrincipalOptions } from "./claims.js";
import { bearerExtractor } from "./extractors.js";
import { defineCredential, type RegisteredCredential } from "./pipeline.js";

export interface JwtCredentialOptions extends RemoteJwksOptions, ClaimsPrincipalOptions {}

export function jwtCredential(o: JwtCredentialOptions): RegisteredCredential {
  const verifyToken = createRemoteJwksVerifier(o);
  return defineCredential({
    extractor: bearerExtractor,
    verifier: {
      verify: async (token) => {
        const verified = await verifyToken(token);
        assertUnbound(verified.claims);
        return verified.claims;
      },
    },
    resolver: claimsResolver(o),
  });
}
