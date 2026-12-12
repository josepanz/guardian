// Credencial API key GAK-1 para validadores remotos. Patrón: chain — formato y CRC locales (barato,
// sin red), luego el estado vigente vía `GET /v1/credentials/status?kid=` con la credencial del
// validador, y recién entonces el recálculo del secreto (GAK-1 §4) con un `KeyDeriver`
// (típicamente un subárbol GKD-1 delegado). Caché positiva <= 60 s invalidada por el feed de
// revocaciones (`RevocationFeed`). Hacia afuera todo rechazo es el mismo 401 genérico.
import { parseApiKey, validateApiKey, type ApiKeyRecord } from "../gak.js";
import type { KeyDeriver } from "../gkd.js";
import { sha256B64u } from "../oauth.js";
import { VerificationCache } from "./cache.js";
import { AuthenticationError, UnavailableError } from "./errors.js";
import { apiKeyExtractor } from "./extractors.js";
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type HeadersInput,
  type HttpOptions,
} from "./http.js";
import type { InvalidatableCredential } from "./introspection-credential.js";
import { defineCredential, type Principal } from "./pipeline.js";

export interface ApiKeyCredentialOptions extends HttpOptions {
  readonly ring: KeyDeriver;
  /** URL de `credentials/status` (p. ej. `https://auth.example.com/v1/credentials/status`). */
  readonly statusUrl: string;
  /** Autenticación del validador (API Client con el scope `credentials:read`). */
  readonly validatorAuth: HeadersInput;
  /** Prefijo de las keys (default `gdn`). */
  readonly prefix?: string;
  /** Cabecera de la key (default `x-api-key`). */
  readonly header?: string;
  readonly cacheTtlSeconds?: number;
  readonly now?: () => number;
}

interface StatusView {
  readonly clientId: string;
  readonly status: string;
  readonly generation: number;
  readonly env: string;
  readonly masterKeyVersion: number;
  readonly tenant: string;
  readonly scopes: readonly string[];
  readonly graceUntil: number | null;
  readonly expiresAt: number | null;
}

const toSeconds = (v: unknown): number | null =>
  typeof v === "string" && !Number.isNaN(Date.parse(v)) ? Math.floor(Date.parse(v) / 1000) : null;

function parseStatus(body: unknown): StatusView | undefined {
  if (!isRecord(body)) return undefined;
  const { clientId, status, generation, env, masterKeyVersion, tenant, scopes } = body;
  if (
    typeof clientId !== "string" ||
    typeof status !== "string" ||
    typeof generation !== "number" ||
    typeof env !== "string" ||
    typeof masterKeyVersion !== "number" ||
    typeof tenant !== "string" ||
    !Array.isArray(scopes)
  ) {
    return undefined;
  }
  return {
    clientId,
    status,
    generation,
    env,
    masterKeyVersion,
    tenant,
    scopes: scopes.filter((s): s is string => typeof s === "string"),
    graceUntil: toSeconds(body.graceUntil),
    expiresAt: toSeconds(body.expiresAt),
  };
}

export function apiKeyCredential(o: ApiKeyCredentialOptions): InvalidatableCredential {
  assertSecureUrl(o.statusUrl, o.allowInsecureHttp);
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const cache = new VerificationCache<Principal>(1000, o.cacheTtlSeconds ?? 60, now);

  async function fetchStatus(kid: string): Promise<StatusView | undefined> {
    const url = new URL(o.statusUrl);
    url.searchParams.set("kid", kid);
    const res = await requestJson(
      url.toString(),
      {
        method: "GET",
        headers: { ...(await resolveHeaders(o.validatorAuth)), accept: "application/json" },
      },
      o,
      "KEY_STATUS_UNAVAILABLE",
    );
    if (res.status === 404) return undefined;
    // 401/403 del validador es una falla de configuración nuestra: se rechaza (cerrado) como 503.
    if (res.status !== 200) throw new UnavailableError("KEY_STATUS_UNAVAILABLE");
    const view = parseStatus(res.body);
    if (view === undefined) throw new UnavailableError("KEY_STATUS_UNAVAILABLE");
    return view;
  }

  const entry = defineCredential({
    extractor: apiKeyExtractor(o.header),
    verifier: {
      verify: async (key): Promise<Principal> => {
        const cacheKey = sha256B64u(key);
        const hit = cache.get(cacheKey);
        if (hit !== undefined) return hit;
        const parts = parseApiKey(key, o.prefix); // BAD_FORMAT / BAD_CRC / PREFIX_MISMATCH
        let view: StatusView | undefined;
        const validation = await validateApiKey({
          ring: o.ring,
          prefix: o.prefix ?? "gdn",
          key,
          now: now(),
          registry: {
            find: async (kid): Promise<ApiKeyRecord | undefined> => {
              view = await fetchStatus(kid);
              if (view === undefined) return undefined;
              return {
                kid,
                env: view.env,
                version: view.masterKeyVersion,
                tenant: view.tenant,
                client: view.clientId,
                generation: view.generation,
                status: view.status,
                expiresAt: view.expiresAt,
                graceUntil: view.graceUntil,
              };
            },
          },
        });
        const v = view;
        if (v === undefined) throw new AuthenticationError("KID_NOT_FOUND");
        const principal: Principal = {
          kind: "client",
          credentialType: "api_key",
          subject: v.clientId,
          tenant: v.tenant,
          clientId: v.clientId,
          scopes: v.scopes,
          permissions: [],
          kid: parts.kid,
          claims: { generation: validation.generation, env: v.env },
        };
        cache.set(cacheKey, principal, [parts.kid, v.clientId], v.expiresAt ?? undefined);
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
