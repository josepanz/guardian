// Credencial `Authorization: Basic base64(client_id:gcs1_...)`. Patrón: strategy sobre un directorio
// de secretos que aporta la aplicación (`ClientSecretDirectory`). Solo se guarda el HMAC con clave
// del secreto (`clientSecretHash`); la comparación es en tiempo constante. Anti-enumeración: si el
// `client_id` no existe se calcula igual el HMAC contra un señuelo y se devuelve el mismo 401.
// Caché positiva <= 60 s (clave = hash de la credencial), invalidada por el feed de revocaciones.
import type { KeyDeriver } from "../gkd.js";
import { clientSecretMatches, isClientSecretFormat, sha256B64u } from "../oauth.js";
import { VerificationCache } from "./cache.js";
import { AuthenticationError } from "./errors.js";
import { basicExtractor } from "./extractors.js";
import type { InvalidatableCredential } from "./introspection-credential.js";
import { defineCredential, type Principal } from "./pipeline.js";

export interface ClientSecretRecord {
  readonly clientId: string;
  /** Hashes vigentes: el actual y, durante la gracia, el anterior. */
  readonly secretHashes: readonly string[];
  /** Versión de master key con la que se calcularon. */
  readonly version: number;
  readonly status: string;
  readonly scopes: readonly string[];
  readonly tenant?: string;
  /** Segundos Unix o `null`. */
  readonly expiresAt: number | null;
}

export interface ClientSecretDirectory {
  find(clientId: string): Promise<ClientSecretRecord | undefined>;
}

export interface BasicCredentialOptions {
  readonly ring: KeyDeriver;
  readonly directory: ClientSecretDirectory;
  readonly cacheTtlSeconds?: number;
  readonly now?: () => number;
}

const DECOY_HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

function decodeBasic(token: string): { clientId: string; secret: string } {
  let text: string;
  try {
    text = Buffer.from(token, "base64").toString("utf8");
  } catch {
    throw new AuthenticationError("BAD_FORMAT");
  }
  const colon = text.indexOf(":");
  const clientId = text.slice(0, colon);
  const secret = text.slice(colon + 1);
  if (colon < 1 || clientId.length > 128 || !isClientSecretFormat(secret)) {
    throw new AuthenticationError("BAD_FORMAT");
  }
  return { clientId, secret };
}

export function basicCredential(o: BasicCredentialOptions): InvalidatableCredential {
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const cache = new VerificationCache<Principal>(1000, o.cacheTtlSeconds ?? 60, now);
  const entry = defineCredential({
    extractor: basicExtractor,
    verifier: {
      verify: async (token): Promise<Principal> => {
        const cacheKey = sha256B64u(token);
        const hit = cache.get(cacheKey);
        if (hit !== undefined) return hit;
        const { clientId, secret } = decodeBasic(token);
        const rec = await o.directory.find(clientId);
        // Con o sin registro se hace el mismo trabajo (HMAC) para no filtrar existencia por tiempo.
        const version = rec?.version ?? o.ring.activeVersion();
        const hashes = rec?.secretHashes ?? [DECOY_HASH];
        let matched = false;
        for (const h of hashes)
          matched = clientSecretMatches(o.ring, version, secret, h) || matched;
        if (rec === undefined || !matched) throw new AuthenticationError("INVALID_CLIENT");
        if (rec.status !== "active") throw new AuthenticationError("CLIENT_INACTIVE");
        if (rec.expiresAt !== null && now() >= rec.expiresAt) {
          throw new AuthenticationError("CLIENT_EXPIRED");
        }
        const principal: Principal = {
          kind: "client",
          credentialType: "basic",
          subject: rec.clientId,
          tenant: rec.tenant,
          clientId: rec.clientId,
          scopes: rec.scopes,
          permissions: [],
          claims: {},
        };
        cache.set(cacheKey, principal, [rec.clientId], rec.expiresAt ?? undefined);
        return principal;
      },
    },
    resolver: { resolve: (p) => p },
  });
  return Object.assign(entry, {
    invalidate: (tag: string) => {
      cache.invalidate(tag);
    },
  });
}
