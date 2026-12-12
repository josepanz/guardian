// Credencial GRS-1 (request firmada). Patrón: adapter sobre `verifyRequest` del core: firma primero,
// nonce después (store caído = 503, replay = 401). El resolver de claves y el store de nonces los
// aporta la aplicación; sin cuerpo crudo capturado se rechaza (la firma cubre el hash del cuerpo
// EXACTO y, una vez parseado, ya no se puede reconstruir).
import { verifyRequest, type GrsKeyResolver, type GrsRequest } from "../grs.js";
import type { NonceStore } from "../nonce-store.js";
import { AuthenticationError, UnavailableError } from "./errors.js";
import { grs1Extractor } from "./extractors.js";
import {
  defineCredential,
  type GuardianRequest,
  type Principal,
  type RegisteredCredential,
} from "./pipeline.js";

export interface GrsClientInfo {
  readonly clientId?: string;
  readonly tenant?: string;
  readonly scopes?: readonly string[];
}

export interface GrsCredentialOptions {
  readonly keys: GrsKeyResolver;
  readonly store: NonceStore;
  /** Metadatos del cliente dueño de un `kid` (scopes, tenant). Sin él, no hay scopes. */
  readonly describe?: (kid: string) => GrsClientInfo | undefined;
  readonly skewSeconds?: number;
}

/** Pares `[nombre, valor]` en el orden original; con `rawHeaders` de Node se respeta tal cual. */
export function grsHeaderPairs(req: GuardianRequest): [string, string][] {
  const pairs: [string, string][] = [];
  if (req.rawHeaders !== undefined) {
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      pairs.push([req.rawHeaders[i] ?? "", req.rawHeaders[i + 1] ?? ""]);
    }
    return pairs;
  }
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    for (const v of typeof value === "string" ? [value] : value) pairs.push([name, v]);
  }
  return pairs;
}

export function grsCredential(o: GrsCredentialOptions): RegisteredCredential {
  return defineCredential({
    extractor: grs1Extractor,
    verifier: {
      verify: async (authorization, ctx) => {
        const body = ctx.request.body;
        // Fallo cerrado: el adapter no capturó el cuerpo crudo (configuración incompleta).
        if (body === undefined) throw new UnavailableError("RAW_BODY_UNAVAILABLE");
        const request: GrsRequest = {
          method: ctx.request.method,
          target: ctx.request.target,
          headers: grsHeaderPairs(ctx.request),
          body,
        };
        return verifyRequest({
          request,
          authorization,
          keys: o.keys,
          store: o.store,
          now: ctx.now,
          ...(o.skewSeconds === undefined ? {} : { skewSeconds: o.skewSeconds }),
        });
      },
    },
    resolver: {
      resolve: (v, type): Principal => {
        const info = o.describe?.(v.kid);
        if (info === undefined && o.describe !== undefined) {
          throw new AuthenticationError("UNKNOWN_KID");
        }
        return {
          kind: "client",
          credentialType: type,
          subject: info?.clientId ?? v.kid,
          tenant: info?.tenant,
          clientId: info?.clientId ?? v.kid,
          scopes: info?.scopes ?? [],
          permissions: [],
          kid: v.kid,
          claims: {},
        };
      },
    },
  });
}
