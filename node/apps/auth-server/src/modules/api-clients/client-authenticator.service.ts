// Autenticación de un API Client en una request. Patrón: strategy por modo (basic, api_key,
// client_credentials, signed) detrás de una única fachada y una cadena común de política
// (`ClientAccessService`). La criptografía es toda del core: HMAC con clave del secreto `gcs1_`,
// validación en capas de GAK-1, verificación de access tokens y GRS-1 con anti-replay.
//   - El modo se decide por la forma de la credencial (Basic, x-api-key, Bearer, GRS1-*); más de una
//     a la vez es ambiguo y se rechaza.
//   - Anti-enumeración: un `client_id` inexistente ejecuta las mismas consultas y el mismo HMAC
//     contra un señuelo y responde el mismo 401 genérico que un secreto equivocado.
//   - Todo rechazo de credencial es 401 sin motivo en el cuerpo; el código estable va a la auditoría.
//   - GRS-1: primero la firma, después la política (IP, rate limit) y recién entonces se consume el
//     nonce; sin store de nonces responde 503. Una firma inválida nunca quema nonces.
// Las cachés de `basic` y `api_key` (≤ 60 s) se invalidan con el feed de revocaciones.
// `verifyPresented` reutiliza TODA la cadena para `POST /v1/credentials/verify` (sin duplicarla).
import {
  Inject,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from "@nestjs/common";
import type { ApiClient, ClientProfile } from "@prisma/client";
import {
  GuardianError,
  parseAuthorization,
  validateApiKey,
  verifyCanonicalSignature,
  verifyRequestSignature,
  type GrsKeyResolver,
  type GrsRequest,
  type NonceStore,
  type VerifiedRequest,
} from "@josepanz/guardian-core";
import {
  CLIENT_PRINCIPAL_KEY,
  type ClientAuthMode,
  type ClientAuthRequest,
  type ClientPrincipal,
} from "../../common/auth/client-principal";
import type { ClientAuthOptions } from "../../common/decorators/client-auth.decorator";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { PrismaApiKeyRegistry } from "../clients/api-key.registry";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";
import { ClientAccessService } from "./client-access.service";
import { ClientSecretService } from "./client-secret.service";
import { LastUsedService } from "./last-used.service";
import { NONCE_STORE } from "./nonce-store.provider";
import { scopeCovers } from "./scopes";
import { SignedCredentialService } from "./signed-credential.service";
import { VerificationCache, type CachedIdentity } from "./verification-cache";

const BEARER = /^Bearer ([A-Za-z0-9._~+/=-]{20,16384})$/;
const MAX_ID_LENGTH = 128;
/** Id inexistente para las consultas señuelo (mismo costo que un cliente sin secretos). */
const DECOY_ID = "00000000-0000-7000-8000-000000000000";

/** Credencial que presenta un tercero al endpoint de verificación remota. */
export type PresentedCredential =
  | { readonly mode: "basic"; readonly token: string }
  | { readonly mode: "api_key"; readonly key: string }
  | {
      readonly mode: "signed";
      readonly kid: string;
      readonly scheme: string;
      readonly canonical: string;
      readonly signature: string;
    };

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" ? v : undefined;

interface Identity {
  readonly apiClient: ApiClient;
  readonly profile: ClientProfile | null;
  readonly tenantPublicId: string;
  readonly kid: string | undefined;
  readonly validUntil: number | null;
  /** Solo `client_credentials`: scopes del token acotados a los vigentes del cliente. */
  readonly scopes?: readonly string[];
  /** Solo `signed`: firma ya verificada; el nonce se consume después de la política. */
  readonly signature?: VerifiedRequest;
}

@Injectable()
export class ClientAuthenticator {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly tokens: AccessTokenVerifierService,
    private readonly registry: PrismaApiKeyRegistry,
    private readonly secrets: ClientSecretService,
    private readonly signed: SignedCredentialService,
    private readonly access: ClientAccessService,
    private readonly cache: VerificationCache,
    private readonly lastUsed: LastUsedService,
    private readonly audit: AuditService,
    @Inject(NONCE_STORE) private readonly nonces: NonceStore,
  ) {}

  /** Autentica la request o lanza 401/403/429/503; fija `req.guardianClient`. */
  async authenticate(req: ClientAuthRequest, opts: ClientAuthOptions): Promise<ClientPrincipal> {
    const mode = await this.detectMode(req);
    if (opts.modes !== undefined && !opts.modes.includes(mode)) {
      return this.deny(mode, "MODE_NOT_ACCEPTED_BY_ROUTE");
    }
    const identity = await this.identify(mode, req);
    const principal = await this.complete(identity, mode, req.ip, opts.profile);
    req[CLIENT_PRINCIPAL_KEY] = principal;
    return principal;
  }

  /**
   * Verifica una credencial que presenta un TERCERO (`POST /v1/credentials/verify`): la misma cadena
   * que `authenticate` (identidad por modo, política, nonce, `lastUsedAt`), sin request propia. El
   * cliente verificado MUST ser del tenant del llamador; si no, es el rechazo genérico (401).
   * Devuelve el principal y `exp` (segundos Unix en que la credencial deja de valer, o `null`).
   */
  async verifyPresented(
    presented: PresentedCredential,
    ctx: { readonly ip: string | undefined; readonly callerTenantId: string },
  ): Promise<{ principal: ClientPrincipal; exp: number | null }> {
    const identity = await this.identifyPresented(presented);
    if (identity.apiClient.tenantId !== ctx.callerTenantId) {
      return this.deny(presented.mode, "TENANT_MISMATCH");
    }
    const principal = await this.complete(identity, presented.mode, ctx.ip, undefined);
    const clientExp = identity.apiClient.expiresAt;
    const exps = [
      identity.validUntil,
      clientExp === null ? null : Math.floor(clientExp.getTime() / 1000),
    ].filter((n): n is number => n !== null);
    return { principal, exp: exps.length === 0 ? null : Math.min(...exps) };
  }

  /** Política de acceso, nonce de GRS-1 y `lastUsedAt`; arma el principal. */
  private async complete(
    identity: Identity,
    mode: ClientAuthMode,
    ip: string | undefined,
    requiredProfile: string | undefined,
  ): Promise<ClientPrincipal> {
    await this.access.assertAccess(identity, { mode, ip, requiredProfile });
    if (mode === "signed") await this.consumeNonce(identity.signature);
    await this.lastUsed.touch(identity.apiClient.id);
    return {
      apiClientId: identity.apiClient.id,
      publicId: identity.apiClient.publicId,
      clientId: identity.apiClient.clientId,
      tenantId: identity.apiClient.tenantId,
      tenantPublicId: identity.tenantPublicId,
      mode,
      scopes: identity.scopes ?? identity.apiClient.scopes,
      profile: identity.profile?.name,
      kid: identity.kid,
    };
  }

  private identifyPresented(p: PresentedCredential): Promise<Identity> {
    switch (p.mode) {
      case "basic":
        return this.identifyBasic(`Basic ${p.token}`);
      case "api_key":
        return this.identifyApiKey(p.key);
      case "signed":
        return this.verifySigned(p.kid, (keys) =>
          verifyCanonicalSignature({
            scheme: p.scheme,
            kid: p.kid,
            canonical: p.canonical,
            signature: p.signature,
            keys,
            now: this.clock.nowSeconds(),
            skewSeconds: this.config.clientApi.grsSkewSeconds,
          }),
        );
    }
  }

  // ------------------------------------------------------------------ modo

  private async detectMode(req: ClientAuthRequest): Promise<ClientAuthMode> {
    const authz = header(req.headers.authorization);
    const lower = authz?.slice(0, 7).toLowerCase() ?? "";
    const found: ClientAuthMode[] = [];
    if (lower.startsWith("basic ")) found.push("basic");
    if (lower === "bearer ") found.push("client_credentials");
    if (authz?.startsWith("GRS1-") === true) found.push("signed");
    if (header(req.headers["x-api-key"]) !== undefined) found.push("api_key");
    const only = found[0];
    if (found.length !== 1 || only === undefined) {
      return this.deny(found[0] ?? "basic", found.length === 0 ? "NO_CREDENTIALS" : "AMBIGUOUS");
    }
    return only;
  }

  private identify(mode: ClientAuthMode, req: ClientAuthRequest): Promise<Identity> {
    switch (mode) {
      case "basic":
        return this.identifyBasic(header(req.headers.authorization) ?? "");
      case "api_key":
        return this.identifyApiKey(header(req.headers["x-api-key"]) ?? "");
      case "client_credentials":
        return this.identifyBearer(req);
      case "signed":
        return this.identifySigned(req);
    }
  }

  // ------------------------------------------------------------------ basic

  private async identifyBasic(raw: string): Promise<Identity> {
    const cacheKey = VerificationCache.keyOf("basic", raw);
    const cached = this.fromCache(cacheKey);
    if (cached !== undefined) return cached;
    const decoded = Buffer.from(raw.slice(6).trim(), "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    const clientId = decoded.slice(0, sep);
    const secret = decoded.slice(sep + 1);
    if (sep < 1 || clientId.length > MAX_ID_LENGTH) return this.deny("basic", "BASIC_MALFORMED");
    const apiClient = await this.prisma.apiClient.findFirst({
      where: { clientId, deletedAt: null },
    });
    // Mismas consultas y mismo HMAC exista o no el cliente (anti-enumeración).
    const match = await this.secrets.verify(apiClient?.id ?? DECOY_ID, secret);
    if (apiClient === null) return this.deny("basic", "UNKNOWN_CLIENT");
    if (!match.matched) return this.deny("basic", "BAD_SECRET");
    const identity = await this.hydrate(apiClient, undefined, match.validUntil);
    if (identity === undefined) return this.deny("basic", "TENANT_INACTIVE");
    this.cache.set(cacheKey, identity);
    return identity;
  }

  // ------------------------------------------------------------------ api_key

  private async identifyApiKey(key: string): Promise<Identity> {
    const cacheKey = VerificationCache.keyOf("api_key", key);
    const cached = this.fromCache(cacheKey);
    if (cached !== undefined) return cached;
    let identity: Identity | undefined;
    try {
      const valid = await validateApiKey({
        ring: this.keys.ring,
        registry: this.registry,
        prefix: this.config.clientApi.apiKeyPrefix,
        key,
        now: this.clock.nowSeconds(),
      });
      const apiClient = await this.prisma.apiClient.findFirst({
        where: { clientId: valid.record.client, deletedAt: null },
      });
      const inGrace = valid.generation < valid.record.generation;
      const limits = [valid.record.expiresAt, inGrace ? valid.record.graceUntil : null].filter(
        (n): n is number => n !== null,
      );
      identity =
        apiClient === null
          ? undefined
          : await this.hydrate(
              apiClient,
              valid.record.kid,
              limits.length === 0 ? null : Math.min(...limits),
            );
      if (identity?.tenantPublicId !== valid.record.tenant) identity = undefined;
    } catch (e) {
      return this.deny("api_key", e instanceof GuardianError ? e.code : "APIKEY_INVALID");
    }
    if (identity === undefined) return this.deny("api_key", "APICLIENT_NOT_FOUND");
    this.cache.set(cacheKey, identity);
    return identity;
  }

  // ------------------------------------------------------------------ client_credentials

  private async identifyBearer(req: ClientAuthRequest): Promise<Identity> {
    const token = BEARER.exec(header(req.headers.authorization) ?? "")?.[1];
    if (token === undefined) return this.deny("client_credentials", "BEARER_MALFORMED");
    let claims;
    try {
      claims = await this.tokens.verify(token, this.config.clientApi.audience);
    } catch (e) {
      if (e instanceof OAuthError) return this.deny("client_credentials", e.reason);
      throw e;
    }
    // Un token de usuario (sesión) o ligado por DPoP no es de un API Client (fallo cerrado).
    if (claims.sid !== undefined || claims.jkt !== undefined) {
      return this.deny("client_credentials", "NOT_A_CLIENT_TOKEN");
    }
    const oauthClient = await this.prisma.client.findFirst({
      where: { clientId: claims.clientId, deletedAt: null },
    });
    const apiClient =
      claims.token.sub === oauthClient?.clientId
        ? await this.prisma.apiClient.findFirst({
            where: { oauthClientId: oauthClient.id, deletedAt: null },
          })
        : null;
    if (apiClient === null) return this.deny("client_credentials", "APICLIENT_NOT_FOUND");
    const identity = await this.hydrate(apiClient, undefined, claims.exp);
    if (identity === undefined) return this.deny("client_credentials", "TENANT_INACTIVE");
    // El token puede traer scopes que el cliente ya no tiene: se acota a los vigentes.
    return {
      ...identity,
      scopes: claims.scope.filter((s) => scopeCovers(apiClient.scopes, s)),
    };
  }

  // ------------------------------------------------------------------ signed

  private async identifySigned(req: ClientAuthRequest): Promise<Identity> {
    const authorization = header(req.headers.authorization) ?? "";
    let kid: string;
    try {
      kid = parseAuthorization(authorization).kid;
    } catch (e) {
      return this.deny("signed", e instanceof GuardianError ? e.code : "BAD_AUTHORIZATION");
    }
    const request = this.grsRequest(req);
    return this.verifySigned(kid, (keys) =>
      verifyRequestSignature({
        request,
        authorization,
        keys,
        now: this.clock.nowSeconds(),
        skewSeconds: this.config.clientApi.grsSkewSeconds,
      }),
    );
  }

  /**
   * GRS-1 con la verificación que aporte quien llama (request completa o canonical ya armado):
   * el `kid` se resuelve, se prueba cada clave vigente y el nonce se consume después de la política.
   */
  private async verifySigned(
    kid: string,
    check: (keys: GrsKeyResolver) => VerifiedRequest,
  ): Promise<Identity> {
    const candidate = await this.signed.resolve(kid);
    if (candidate === undefined) {
      // Señuelo: misma verificación contra una clave inexistente (anti-enumeración de kid).
      try {
        check(() => ({ alg: "hmac", key: Buffer.alloc(32) }));
      } catch {
        // siempre falla: solo importa el costo
      }
      return this.deny("signed", "UNKNOWN_KID");
    }
    let verified: VerifiedRequest | undefined;
    let failure = "INVALID_SIGNATURE";
    for (const key of candidate.keys) {
      try {
        verified = check(() => key);
        break;
      } catch (e) {
        failure = e instanceof GuardianError ? e.code : failure;
      }
    }
    if (verified === undefined) return this.deny("signed", failure);
    const identity = await this.hydrate(candidate.apiClient, kid, null, candidate.profile);
    if (identity === undefined) return this.deny("signed", "TENANT_INACTIVE");
    return { ...identity, signature: verified };
  }

  private async consumeNonce(verified: VerifiedRequest | undefined): Promise<void> {
    if (verified === undefined) return this.deny("signed", "NONCE_MISSING");
    let fresh: boolean;
    try {
      fresh = await this.nonces.consume(
        `${verified.kid}:${verified.nonce}`,
        2 * this.config.clientApi.grsSkewSeconds,
      );
    } catch {
      throw new ServiceUnavailableException(); // sin store de nonces: fallo cerrado
    }
    if (!fresh) return this.deny("signed", "REPLAYED_NONCE");
  }

  private grsRequest(req: ClientAuthRequest): GrsRequest {
    const headers: [string, string][] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      headers.push([req.rawHeaders[i] ?? "", req.rawHeaders[i + 1] ?? ""]);
    }
    return {
      method: req.method,
      target: req.originalUrl,
      headers,
      body: req.rawBody ?? Buffer.alloc(0),
    };
  }

  // ------------------------------------------------------------------ común

  private fromCache(key: string): Identity | undefined {
    const hit = this.cache.get(key);
    if (hit === undefined) return undefined;
    const until = hit.validUntil;
    return until !== null && this.clock.nowSeconds() >= until ? undefined : hit;
  }

  /** Tenant activo y perfil del cliente; `undefined` si el tenant ya no está activo. */
  private async hydrate(
    apiClient: ApiClient,
    kid: string | undefined,
    validUntil: number | null,
    knownProfile?: ClientProfile | null,
  ): Promise<CachedIdentity | undefined> {
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: apiClient.tenantId, status: "active", deletedAt: null },
    });
    if (tenant === null) return undefined;
    const profile =
      knownProfile !== undefined
        ? knownProfile
        : apiClient.profileId === null
          ? null
          : await this.prisma.clientProfile.findFirst({ where: { id: apiClient.profileId } });
    return { apiClient, profile, tenantPublicId: tenant.publicId, kid, validUntil };
  }

  /** 401 genérico; el motivo real va solo a la auditoría (código estable, sin secretos). */
  private async deny(mode: ClientAuthMode, reason: string): Promise<never> {
    await this.audit.recordSafe({
      scope: "scope:global",
      actor: "client:unauthenticated",
      action: "client.auth",
      resource: `mode:${mode}`,
      outcome: "failure",
      reason: reason.slice(0, 60),
    });
    throw new UnauthorizedException();
  }
}
