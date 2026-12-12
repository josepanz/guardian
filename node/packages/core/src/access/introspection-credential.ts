// Credencial Bearer por introspección RFC 7662 con caché positiva (<= 60 s, por hash del token) e
// invalidación por revocación. Patrón: factory sobre `requestJson`. Solo `active: true` pasa; todo
// lo demás es 401; un fallo de red es 503. Sin stale-if-error.
import { sha256B64u } from "../oauth.js";
import { VerificationCache, type Invalidatable } from "./cache.js";
import { assertUnbound, claimsResolver, type ClaimsPrincipalOptions } from "./claims.js";
import { AuthenticationError } from "./errors.js";
import { bearerExtractor } from "./extractors.js";
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type HeadersInput,
  type HttpOptions,
} from "./http.js";
import { defineCredential, type RegisteredCredential } from "./pipeline.js";

export interface IntrospectionCredentialOptions extends HttpOptions, ClaimsPrincipalOptions {
  readonly introspectionUrl: string;
  /** Autenticación del propio cliente que introspecciona (p. ej. `Authorization: Basic ...`). */
  readonly clientAuth: HeadersInput;
  readonly issuer?: string;
  readonly audience?: string;
  /** TTL de la caché positiva en segundos (default 30, máximo 60). */
  readonly cacheTtlSeconds?: number;
  readonly now?: () => number;
}

export type InvalidatableCredential = RegisteredCredential & Invalidatable;

export function introspectionCredential(
  o: IntrospectionCredentialOptions,
): InvalidatableCredential {
  assertSecureUrl(o.introspectionUrl, o.allowInsecureHttp);
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const cache = new VerificationCache<Record<string, unknown>>(1000, o.cacheTtlSeconds ?? 30, now);
  const entry = defineCredential({
    extractor: bearerExtractor,
    verifier: {
      verify: async (token) => {
        const key = sha256B64u(token);
        const hit = cache.get(key);
        if (hit !== undefined) return hit;
        const res = await requestJson(
          o.introspectionUrl,
          {
            method: "POST",
            headers: {
              ...(await resolveHeaders(o.clientAuth)),
              "content-type": "application/x-www-form-urlencoded",
              accept: "application/json",
            },
            body: new URLSearchParams({ token, token_type_hint: "access_token" }).toString(),
          },
          o,
          "INTROSPECTION_UNAVAILABLE",
        );
        const body = res.body;
        if (res.status !== 200 || !isRecord(body) || body.active !== true) {
          throw new AuthenticationError("TOKEN_INACTIVE");
        }
        const exp = typeof body.exp === "number" ? body.exp : undefined;
        if (exp === undefined || exp <= now()) throw new AuthenticationError("TOKEN_EXPIRED");
        if (o.issuer !== undefined && body.iss !== o.issuer)
          throw new AuthenticationError("BAD_ISSUER");
        if (o.audience !== undefined) {
          const aud = Array.isArray(body.aud) ? body.aud : [body.aud];
          if (!aud.includes(o.audience)) throw new AuthenticationError("BAD_AUDIENCE");
        }
        assertUnbound(body);
        const tags = [body.client_id, body.sub].filter((t): t is string => typeof t === "string");
        cache.set(key, body, tags, exp);
        return body;
      },
    },
    resolver: claimsResolver(o),
  });
  return Object.assign(entry, {
    invalidate: (tag: string) => {
      cache.invalidate(tag);
    },
  });
}
