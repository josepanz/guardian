// Verificación delegada al auth-server (spec/CREDENTIAL-VERIFY.md): modo POR DEFECTO de los adapters
// para API key GAK-1, Basic `gcs1_` y GRS-1. Patrón: gateway + decorator de caché — un cliente
// compartido (`RemoteCredentialClient`) hace `POST /v1/credentials/verify` con la credencial del
// resource server (scope `credentials:verify`) y guarda el resultado positivo <= 60 s, invalidado por
// el feed de revocaciones. Fallo cerrado: 5xx, timeout, 401/403/429 del propio RS o una respuesta que
// no es exactamente `active: true` nunca aceptan. GRS-1 nunca se cachea (nonce de un solo uso).
import { parseApiKey } from "../gak.js";
import { b64uEncode } from "../bytes.js";
import { GuardianError } from "../errors.js";
import {
  checkVerifyRequest,
  verifyCacheKey,
  type VerifyCredentialRequest,
  type VerifyCredentialResult,
} from "../credential-verify.js";
import { canonicalRequest, parseAuthorization } from "../grs.js";
import { MAX_VERIFICATION_TTL_SECONDS, VerificationCache, type Invalidatable } from "./cache.js";
import { AuthenticationError, UnavailableError } from "./errors.js";
import { apiKeyExtractor, basicExtractor, grs1Extractor } from "./extractors.js";
import { grsHeaderPairs } from "./grs-credential.js";
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type HeadersInput,
  type HttpOptions,
} from "./http.js";
import type { InvalidatableCredential } from "./introspection-credential.js";
import {
  defineCredential,
  type GuardianRequest,
  type Principal,
  type PrincipalResolver,
} from "./pipeline.js";

export interface RemoteCredentialOptions extends HttpOptions {
  /** URL de `credentials/verify` (p. ej. `https://auth.example.com/v1/credentials/verify`). */
  readonly verifyUrl: string;
  /** Autenticación del resource server (API Client con el scope `credentials:verify`). */
  readonly validatorAuth: HeadersInput;
  /** TTL máximo de la caché positiva en segundos (default y máximo 60). */
  readonly cacheTtlSeconds?: number;
  readonly now?: () => number;
}

const MAX_KEYS_PER_CLIENT = 64;

function parseResult(body: unknown, type: string): VerifyCredentialResult | undefined {
  if (!isRecord(body) || body.active !== true) return undefined;
  const { client_id: clientId, tenant, scopes, kid, profile, exp, cache_ttl: ttl } = body;
  if (
    body.type !== type ||
    typeof clientId !== "string" ||
    clientId === "" ||
    typeof tenant !== "string" ||
    !Array.isArray(scopes) ||
    !scopes.every((s): s is string => typeof s === "string") ||
    (exp !== null && typeof exp !== "number") ||
    typeof ttl !== "number" ||
    !Number.isInteger(ttl)
  ) {
    return undefined;
  }
  return {
    active: true,
    type,
    client_id: clientId,
    sub: typeof body.sub === "string" ? body.sub : clientId,
    tenant,
    scopes,
    status: "active",
    ...(typeof kid === "string" ? { kid } : {}),
    ...(typeof profile === "string" ? { profile } : {}),
    exp,
    cache_ttl: ttl,
  } as VerifyCredentialResult; // el resto de los campos se validó arriba
}

/** Cliente HTTP del endpoint más la caché positiva; lo comparten las tres credenciales remotas. */
export class RemoteCredentialClient implements Invalidatable {
  readonly #cache: VerificationCache<VerifyCredentialResult>;
  readonly #byClient = new Map<string, Set<string>>();
  readonly #now: () => number;
  readonly #ttl: number;

  constructor(private readonly o: RemoteCredentialOptions) {
    assertSecureUrl(o.verifyUrl, o.allowInsecureHttp);
    this.#now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
    this.#ttl = o.cacheTtlSeconds ?? MAX_VERIFICATION_TTL_SECONDS;
    this.#cache = new VerificationCache(10_000, this.#ttl, this.#now);
  }

  /** Descarta todo lo cacheado para un `client_id` o `kid` (evento del feed de revocaciones). */
  invalidate(tag: string): void {
    this.#cache.invalidate(tag);
  }

  /** Verifica con la caché (solo `api_key` y `basic`); lanza un `AccessError` si no es válida. */
  async verify(req: VerifyCredentialRequest): Promise<VerifyCredentialResult> {
    const cacheKey = req.type === "grs1" ? undefined : verifyCacheKey(req.type, req.credential);
    if (cacheKey !== undefined) {
      const hit = this.#cache.get(cacheKey);
      if (hit !== undefined) return hit;
    }
    const res = await this.#call(req);
    if (cacheKey !== undefined && res.cache_ttl > 0) {
      const ttl = Math.min(res.cache_ttl, this.#ttl, MAX_VERIFICATION_TTL_SECONDS);
      const tags = [res.client_id, ...(res.kid === undefined ? [] : [res.kid])];
      const hard = Math.min(this.#now() + ttl, res.exp ?? Infinity);
      this.#cache.set(cacheKey, res, tags, hard);
      this.#trackClient(res.client_id, cacheKey);
    }
    return res;
  }

  /** Acota las entradas por cliente (CREDENTIAL-VERIFY §6: <= 64). */
  #trackClient(clientId: string, key: string): void {
    const keys = this.#byClient.get(clientId) ?? new Set<string>();
    keys.add(key);
    if (keys.size > MAX_KEYS_PER_CLIENT) {
      const oldest = keys.values().next();
      if (!oldest.done) {
        keys.delete(oldest.value);
        this.#cache.invalidate(oldest.value);
      }
    }
    this.#byClient.set(clientId, keys);
  }

  async #call(req: VerifyCredentialRequest): Promise<VerifyCredentialResult> {
    const { clientIp, ...fields } = req;
    const body = JSON.stringify({
      ...fields,
      ...(clientIp === undefined ? {} : { client_ip: clientIp }),
    });
    const res = await requestJson(
      this.o.verifyUrl,
      {
        method: "POST",
        headers: {
          ...(await resolveHeaders(this.o.validatorAuth)),
          "content-type": "application/json",
          accept: "application/json",
        },
        body,
      },
      this.o,
      "CREDENTIAL_VERIFY_UNAVAILABLE",
    );
    // 400: la credencial presentada no tiene forma de credencial. 401/403/429: es el RS quien falla.
    if (res.status === 400) throw new AuthenticationError("BAD_CREDENTIAL");
    if (res.status !== 200) throw new UnavailableError("CREDENTIAL_VERIFY_UNAVAILABLE");
    if (isRecord(res.body) && res.body.active === false) {
      throw new AuthenticationError("CREDENTIAL_INACTIVE");
    }
    const parsed = parseResult(res.body, req.type);
    if (parsed === undefined) throw new UnavailableError("CREDENTIAL_VERIFY_BAD_RESPONSE");
    return parsed;
  }
}

export function toPrincipal(r: VerifyCredentialResult): Principal {
  return {
    kind: "client",
    credentialType: r.type,
    subject: r.sub,
    tenant: r.tenant,
    clientId: r.client_id,
    scopes: r.scopes,
    permissions: [],
    kid: r.kid,
    claims: { ...(r.profile === undefined ? {} : { profile: r.profile }), exp: r.exp },
  };
}

const resolver: PrincipalResolver<VerifyCredentialResult> = { resolve: (r) => toPrincipal(r) };

type Fields =
  | { readonly type: "api_key" | "basic"; readonly credential: string }
  | {
      readonly type: "grs1";
      readonly kid: string;
      readonly scheme: string;
      readonly canonical: string;
      readonly signature: string;
    };

/**
 * Arma el pedido validándolo con el mismo `checkVerifyRequest` que usa el servidor (una credencial
 * sin forma de credencial es un 401, sin red). Un `req.ip` que no es literal IP se omite.
 */
function buildRequest(fields: Fields, req: GuardianRequest): VerifyCredentialRequest {
  if (req.ip !== undefined) {
    try {
      return checkVerifyRequest({ ...fields, client_ip: req.ip });
    } catch (e) {
      if (!(e instanceof GuardianError) || e.code !== "BAD_CLIENT_IP") throw e;
    }
  }
  return checkVerifyRequest(fields);
}

export interface RemoteApiKeyOptions {
  /** Prefijo de las keys (default sin pre-chequeo local: se delega todo en el servidor). */
  readonly prefix?: string;
  /** Cabecera de la key (default `x-api-key`). */
  readonly header?: string;
}

/** API key GAK-1 verificada por el auth-server. El formato y el CRC se pre-chequean sin red. */
export function remoteApiKeyCredential(
  client: RemoteCredentialClient,
  o: RemoteApiKeyOptions = {},
): InvalidatableCredential {
  const entry = defineCredential({
    extractor: apiKeyExtractor(o.header),
    verifier: {
      verify: async (key, ctx) => {
        if (o.prefix !== undefined) parseApiKey(key, o.prefix); // BAD_FORMAT / BAD_CRC / PREFIX_MISMATCH
        return client.verify(buildRequest({ type: "api_key", credential: key }, ctx.request));
      },
    },
    resolver,
  });
  return Object.assign(entry, {
    invalidate: (tag: string) => {
      client.invalidate(tag);
    },
  });
}

/** `Authorization: Basic` con secreto `gcs1_` verificado por el auth-server. */
export function remoteBasicCredential(client: RemoteCredentialClient): InvalidatableCredential {
  const entry = defineCredential({
    extractor: basicExtractor,
    verifier: {
      verify: (token, ctx) =>
        client.verify(buildRequest({ type: "basic", credential: token }, ctx.request)),
    },
    resolver,
  });
  return Object.assign(entry, {
    invalidate: (tag: string) => {
      client.invalidate(tag);
    },
  });
}

/**
 * GRS-1: el RS arma el canonical con el cuerpo crudo y envía canonical, kid, esquema y firma; el
 * cuerpo nunca viaja. Sin caché: el nonce lo consume el auth-server.
 */
export function remoteGrsCredential(client: RemoteCredentialClient): InvalidatableCredential {
  const entry = defineCredential({
    extractor: grs1Extractor,
    verifier: {
      verify: (authorization, ctx) => {
        const body = ctx.request.body;
        // Fallo cerrado: el adapter no capturó el cuerpo crudo (configuración incompleta).
        if (body === undefined) throw new UnavailableError("RAW_BODY_UNAVAILABLE");
        const p = parseAuthorization(authorization);
        const canonical = canonicalRequest(
          {
            method: ctx.request.method,
            target: ctx.request.target,
            headers: grsHeaderPairs(ctx.request),
            body,
          },
          p.headerNames,
          p.ts,
          p.nonce,
        );
        return client.verify(
          buildRequest(
            {
              type: "grs1",
              kid: p.kid,
              scheme: p.scheme,
              canonical,
              signature: b64uEncode(p.signature),
            },
            ctx.request,
          ),
        );
      },
    },
    resolver,
  });
  return Object.assign(entry, {
    invalidate: (tag: string) => {
      client.invalidate(tag);
    },
  });
}
