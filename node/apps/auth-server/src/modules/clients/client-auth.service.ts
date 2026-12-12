// Autenticación de clientes en los endpoints de OAuth. Patrón: strategy por método — un método
// por solicitud (RFC 6749 §2.3: no se combinan) y el que se presenta debe ser EXACTAMENTE el
// registrado para el cliente (sin degradar a otro más débil).
//   client_secret_basic / client_secret_post: `gcs1_` verificado con HMAC con clave (core).
//   private_key_jwt: client assertion firmada con una ClientJwk activa (aud, jti de un solo uso).
//   gak1_api_key: key GAK-1 en `x-api-key`, validada en capas por el core.
//   none: cliente público (solo client_id; sin secreto).
// Anti-enumeración: un client_id inexistente ejecuta el mismo cálculo HMAC contra un señuelo y
// responde el mismo 401 genérico. El motivo real va solo a la auditoría/log (código estable).
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import {
  GuardianError,
  clientSecretHash,
  clientSecretMatches,
  ctEqual,
  validateApiKey,
  verifyJwtWithJwks,
  type PublicJwk,
} from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { ClientAccessService } from "../api-clients/client-access.service";
import { JtiService } from "../oauth/jti.service";
import type { OAuthParams } from "../oauth/params";
import { PrismaApiKeyRegistry } from "./api-key.registry";

export type ClientAuthMethod =
  "none" | "client_secret_basic" | "client_secret_post" | "private_key_jwt" | "gak1_api_key";

export interface ClientAuthRequest {
  readonly authorization: string | undefined;
  readonly apiKey: string | undefined;
  readonly params: OAuthParams;
  /** IP real (`req.ip`, ya resuelta con los proxies de confianza): la allowlist del API Client la usa. */
  readonly ip?: string | undefined;
}

export interface AuthenticatedClient {
  readonly client: Client;
  readonly method: ClientAuthMethod;
}

export const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_ALGS = ["ES256", "EdDSA", "RS256"] as const;

interface Presented {
  readonly method: ClientAuthMethod;
  readonly clientId: string | undefined;
  readonly secret?: string;
  readonly assertion?: string;
  readonly apiKey?: string;
}

function fail(reason: string): never {
  throw new OAuthError("invalid_client", {
    reason,
    wwwAuthenticate: 'Basic realm="guardian", charset="UTF-8"',
  });
}

/** Decodifica `Authorization: Basic` (RFC 6749 §2.3.1: id y secreto en form-urlencoded). */
function decodeBasic(header: string): { id: string; secret: string } {
  const b64 = header.slice(6).trim();
  const raw = Buffer.from(b64, "base64").toString("utf8");
  const sep = raw.indexOf(":");
  if (sep < 1) return fail("BASIC_MALFORMED");
  try {
    return {
      id: decodeURIComponent(raw.slice(0, sep).replaceAll("+", "%20")),
      secret: decodeURIComponent(raw.slice(sep + 1).replaceAll("+", "%20")),
    };
  } catch {
    return fail("BASIC_MALFORMED");
  }
}

/** Claims de una assertion SIN verificar: solo para ubicar al cliente; después se verifica la firma. */
function unverifiedPayload(jwt: string): Record<string, unknown> {
  const part = jwt.split(".")[1];
  if (part === undefined) return {};
  try {
    const v: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    return typeof v === "object" && v !== null && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v))
      : {};
  } catch {
    return {};
  }
}

/** JWK pública guardada (JSON) a `PublicJwk`; descarta miembros no textuales y claves con parte privada. */
export function toPublicJwk(json: unknown, kid: string, alg: string): PublicJwk | undefined {
  if (typeof json !== "object" || json === null || Array.isArray(json)) return undefined;
  const members: Record<string, string> = {};
  for (const [name, value] of Object.entries(json)) {
    if (typeof value === "string") members[name] = value;
  }
  if (
    members.kty === undefined ||
    ["d", "p", "q", "dp", "dq", "qi", "k"].some((m) => m in members)
  ) {
    return undefined;
  }
  return { ...members, kty: members.kty, kid, alg };
}

@Injectable()
export class ClientAuthService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly jti: JtiService,
    private readonly registry: PrismaApiKeyRegistry,
    private readonly access: ClientAccessService,
  ) {}

  /** Audiencias aceptadas en una client assertion: el issuer o la URL del endpoint de token. */
  private assertionAudiences(): string[] {
    return [this.config.issuer, `${this.config.issuer}/oauth2/token`];
  }

  private present(req: ClientAuthRequest): Presented {
    const bodySecret = req.params.get("client_secret");
    const assertion = req.params.get("client_assertion");
    const bodyId = req.params.get("client_id");
    const methods: Presented[] = [];
    const authz = req.authorization;
    if (authz?.toLowerCase().startsWith("basic ") === true) {
      const { id, secret } = decodeBasic(authz);
      methods.push({ method: "client_secret_basic", clientId: id, secret });
    }
    if (bodySecret !== undefined) {
      methods.push({ method: "client_secret_post", clientId: bodyId, secret: bodySecret });
    }
    if (assertion !== undefined) {
      if (req.params.get("client_assertion_type") !== ASSERTION_TYPE) fail("ASSERTION_TYPE");
      const iss = unverifiedPayload(assertion).iss;
      methods.push({
        method: "private_key_jwt",
        clientId: typeof iss === "string" ? iss : undefined,
        assertion,
      });
    }
    if (req.apiKey !== undefined) {
      methods.push({ method: "gak1_api_key", clientId: undefined, apiKey: req.apiKey });
    }
    if (methods.length > 1) {
      throw new OAuthError("invalid_request", { reason: "MULTIPLE_CLIENT_AUTH_METHODS" });
    }
    return methods[0] ?? { method: "none", clientId: bodyId };
  }

  async authenticate(req: ClientAuthRequest): Promise<AuthenticatedClient> {
    const presented = this.present(req);
    try {
      const authenticated = await this.verify(presented);
      await this.assertApiClientPolicy(authenticated, req.ip);
      return authenticated;
    } catch (e) {
      if (e instanceof OAuthError && e.oauthCode === "invalid_client") {
        await this.audit.recordSafe({
          scope: "scope:global",
          actor: "client:unauthenticated",
          action: "client.auth",
          resource: `method:${presented.method}`,
          outcome: "failure",
          reason: e.reason,
        });
      }
      throw e;
    }
  }

  /**
   * Si el cliente OAuth pertenece a un API Client, aplica su política (estado, vencimiento, modo
   * `client_credentials`, IP real y rate limit). Un cliente OAuth sin API Client no se toca.
   */
  private async assertApiClientPolicy(
    a: AuthenticatedClient,
    ip: string | undefined,
  ): Promise<void> {
    if (a.method === "none") return;
    const denied = await this.access.checkOauthClient(a.client.id, ip);
    if (denied !== undefined) fail(denied);
  }

  private async verify(p: Presented): Promise<AuthenticatedClient> {
    if (p.method === "gak1_api_key" && p.apiKey !== undefined) return this.verifyApiKey(p.apiKey);
    if (p.clientId === undefined) return fail("NO_CLIENT_ID");
    const client = await this.prisma.client.findFirst({
      where: { clientId: p.clientId, deletedAt: null },
    });
    if (client === null) {
      this.decoy(p);
      return fail("UNKNOWN_CLIENT");
    }
    if (client.status !== "active") return fail("CLIENT_INACTIVE");
    if (client.tokenEndpointAuthMethod !== p.method) return fail("AUTH_METHOD_MISMATCH");
    switch (p.method) {
      case "none":
        if (client.type !== "public") return fail("CONFIDENTIAL_WITHOUT_CREDENTIALS");
        return { client, method: "none" };
      case "client_secret_basic":
      case "client_secret_post":
        await this.verifySecret(client, p.secret ?? "");
        return { client, method: p.method };
      case "private_key_jwt":
        await this.verifyAssertion(client, p.assertion ?? "");
        return { client, method: "private_key_jwt" };
      case "gak1_api_key":
        return fail("API_KEY_REQUIRES_HEADER");
    }
  }

  /** Mismo costo criptográfico que un cliente real, para no revelar si el client_id existe. */
  private decoy(p: Presented): void {
    const version = this.keys.ring.activeVersion();
    const secret = p.secret ?? p.apiKey ?? p.assertion ?? "";
    const h = clientSecretHash(this.keys.ring, version, secret, "issue");
    ctEqual(h, clientSecretHash(this.keys.ring, version, "decoy", "issue"));
  }

  private async verifySecret(client: Client, secret: string): Promise<void> {
    const rows = await this.prisma.clientSecret.findMany({
      where: { clientId: client.id, status: "active" },
    });
    const now = this.clock.nowDate().getTime();
    let ok = false;
    // Se recorren todas las filas sin cortar en la primera coincidencia.
    for (const row of rows) {
      const alive =
        (row.expiresAt === null || row.expiresAt.getTime() > now) &&
        (row.graceUntil === null || row.graceUntil.getTime() > now);
      let match = false;
      try {
        match = clientSecretMatches(this.keys.ring, row.masterKeyVersion, secret, row.secretHash);
      } catch {
        match = false; // versión de master key retirada o desconocida
      }
      ok = (alive && match) || ok;
    }
    if (!ok) fail("BAD_SECRET");
  }

  private async verifyAssertion(client: Client, assertion: string): Promise<void> {
    const jwks = await this.prisma.clientJwk.findMany({
      where: { clientId: client.id, status: "active" },
    });
    const now = this.clock.nowSeconds();
    const usable = jwks
      .filter((k) => k.expiresAt === null || k.expiresAt.getTime() / 1000 > now)
      .map((k) => toPublicJwk(k.publicJwk, k.kid, k.alg))
      .filter((k): k is PublicJwk => k !== undefined);
    let payload: Record<string, unknown>;
    try {
      payload = verifyJwtWithJwks(assertion, usable, { algorithms: ASSERTION_ALGS }).payload;
    } catch (e) {
      return fail(e instanceof GuardianError ? `ASSERTION_${e.code}` : "ASSERTION_INVALID");
    }
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    const { exp, iat, jti, sub, iss } = payload;
    if (iss !== client.clientId || sub !== client.clientId) return fail("ASSERTION_ISS_SUB");
    if (!aud.some((a) => typeof a === "string" && this.assertionAudiences().includes(a))) {
      return fail("ASSERTION_AUD");
    }
    if (typeof exp !== "number" || typeof jti !== "string" || jti === "") {
      return fail("ASSERTION_CLAIMS");
    }
    const skew = this.config.signing.clockSkewSeconds;
    if (now >= exp + skew) return fail("ASSERTION_EXPIRED");
    const issuedAt = typeof iat === "number" ? iat : now;
    if (exp - issuedAt > this.config.oauth.clientAssertionMaxSeconds) return fail("ASSERTION_LONG");
    const fresh = await this.jti.consume(
      `client-assertion:${client.clientId}`,
      jti,
      new Date((exp + skew) * 1000),
    );
    if (!fresh) fail("ASSERTION_REPLAY");
  }

  private async verifyApiKey(key: string): Promise<AuthenticatedClient> {
    let recordClient: string;
    try {
      const valid = await validateApiKey({
        ring: this.keys.ring,
        registry: this.registry,
        prefix: this.config.clientApi.apiKeyPrefix,
        key,
        now: this.clock.nowSeconds(),
      });
      recordClient = valid.record.client;
    } catch (e) {
      return fail(e instanceof GuardianError ? `APIKEY_${e.code}` : "APIKEY_INVALID");
    }
    const apiClient = await this.prisma.apiClient.findFirst({
      where: { clientId: recordClient, deletedAt: null },
    });
    const now = this.clock.nowDate().getTime();
    if (
      apiClient?.status !== "active" ||
      apiClient.oauthClientId === null ||
      (apiClient.expiresAt !== null && apiClient.expiresAt.getTime() <= now) ||
      !apiClient.allowedAuthModes.includes("client_credentials")
    ) {
      return fail("APICLIENT_NOT_ALLOWED");
    }
    const client = await this.prisma.client.findFirst({
      where: { id: apiClient.oauthClientId, deletedAt: null },
    });
    if (client?.status !== "active" || client.tokenEndpointAuthMethod !== "gak1_api_key") {
      return fail("CLIENT_NOT_ALLOWED");
    }
    return { client, method: "gak1_api_key" };
  }
}
