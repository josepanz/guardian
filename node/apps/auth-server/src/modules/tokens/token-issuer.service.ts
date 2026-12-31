// Emisión de tokens. Patrón: facade sobre el core — el access token (JWT `at+jwt`) se firma con
// `signAccessToken` y la clave activa de `SigningKeysService` (desenvuelta de GKB-1 solo para
// firmar); el id_token con `signJwt`; el refresh opaco con `generateRefreshToken` y se guarda su
// HMAC. Los claims siguen TOKENS §1: iss sub aud exp iat nbf jti tid client_id (+ sid scope amr
// acr auth_time cnf act). El TTL se acota a 300..min(900, ACCESS_TOKEN_MAX_TTL_SECONDS).
// El perfil del cliente (o del tenant) decide la forma de la firma: `classic` JWS compacto ES256;
// `hybrid` JWS compacto ES256 con la firma ML-DSA-65 en el header `pqs`; `pq` JWS compacto
// `ML-DSA-65` (spec/PQ-PROFILES §4 y §5). Access y ID token siguen el mismo perfil.
import { Inject, Injectable } from "@nestjs/common";
import type { Client, Tenant } from "@prisma/client";
import {
  generateRefreshToken,
  randomUuid,
  refreshTokenHash,
  signAccessToken,
  signJwsCompact,
  signJwsCompactPqs,
  signJwt,
  type PqProfile,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { attributeClaims } from "../attributes/attribute-rules";
import { AttributesService } from "../attributes/attributes.service";
import { emittableClaims, type MappedClaims } from "../jit/map-rules";
import { ResourceClaimsService } from "../resources/resource-claims.service";
import { SigningKeysService } from "../signing-keys/signing-keys.service";
import { TokenProfileService } from "./token-profile.service";

export interface AccessTokenInput {
  readonly client: Client;
  readonly tenant: Tenant;
  readonly subject: string;
  readonly audience: readonly string[];
  readonly scope: string;
  readonly sid?: string;
  readonly amr?: readonly string[];
  readonly acr?: string;
  readonly authTime?: number;
  readonly dpopJkt?: string | undefined;
  /** Delegación de token exchange (RFC 8693 §4.1). */
  readonly act?: { readonly sub: string };
  /** Grant de atestación de app: claims `att` y `att_verdict`. */
  readonly attestation?: {
    readonly platform: "android" | "ios";
    readonly verdict: "pass" | "fail";
  };
  /** TTL propio del grant (60..900); sin él, el del cliente (300..900). */
  readonly ttlSeconds?: number;
}

export interface IssuedAccessToken {
  readonly token: string;
  readonly jti: string;
  readonly expiresIn: number;
}

export interface IdTokenInput {
  readonly client: Client;
  readonly subject: string;
  readonly sid: string;
  readonly nonce?: string | undefined;
  readonly amr: readonly string[];
  readonly acr: string;
  readonly authTime: number;
  readonly email?: string;
}

export interface RefreshInput {
  readonly tenantId: string;
  readonly sessionId: string;
  readonly clientId: string;
  readonly familyId: string;
  readonly scope: string;
  readonly audience: string | null;
  readonly dpopJkt: string | null;
  readonly expiresAt: Date;
}

@Injectable()
export class TokenIssuerService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly signing: SigningKeysService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly prisma: PrismaService,
    private readonly profiles: TokenProfileService,
    private readonly resources: ResourceClaimsService,
    private readonly attributes: AttributesService,
  ) {}

  accessTtl(client: Client): number {
    const max = Math.min(900, this.config.signing.accessTokenMaxTtlSeconds);
    return Math.min(Math.max(client.accessTokenTtlSeconds, 300), max);
  }

  /**
   * Claims agregados por las reglas `map` de la fuente de identidad del usuario (si `subject` es un
   * usuario). Se revalidan contra la allowlist ACTUAL y nunca incluyen un claim reservado.
   */
  private async mappedClaims(tenantId: string, subject: string): Promise<MappedClaims> {
    const user = await this.prisma.user.findFirst({
      where: { publicId: subject, tenantId, deletedAt: null },
    });
    return user === null
      ? {}
      : emittableClaims(user.mappedClaims, this.config.mapping.allowedClaims);
  }

  /**
   * Atributos extensibles del usuario que salen como claims (oleada 22): SOLO dentro del claim `ext`,
   * solo definiciones con `claim`, con el nombre en la allowlist ACTUAL y el scope pedido entre los
   * del token. `ext` es un claim reservado: ni los claims mapeados ni nada más lo puede ocupar.
   */
  private async extClaims(tenantId: string, subject: string, scope: string): Promise<object> {
    const user = await this.prisma.user.findFirst({
      where: { publicId: subject, tenantId, deletedAt: null },
    });
    if (user === null) return {};
    const defs = await this.attributes.defs(tenantId, "user");
    if (!defs.some((d) => d.claim !== null)) return {};
    return attributeClaims(
      defs,
      user.attributes,
      new Set(scope.split(" ").filter((s) => s !== "")),
      this.config.mapping.allowedClaims,
    );
  }

  async issueAccessToken(i: AccessTokenInput): Promise<IssuedAccessToken> {
    const now = this.clock.nowSeconds();
    const ttlSeconds =
      i.ttlSeconds === undefined
        ? this.accessTtl(i.client)
        : Math.min(i.ttlSeconds, this.config.signing.accessTokenMaxTtlSeconds);
    const jti = randomUuid();
    // Permisos del recurso pedido (oleada 18b): van DESPUÉS de los claims mapeados y `permissions` es
    // un claim reservado, así que ningún atributo externo puede forjarlo.
    const permissions = await this.resources.permissionsFor({
      tenantId: i.tenant.id,
      audience: i.audience,
      subject: i.subject,
      clientId: i.client.clientId,
      scope: i.scope,
    });
    const extraClaims: Record<string, unknown> = {
      ...(await this.mappedClaims(i.tenant.id, i.subject)),
      ...(await this.extClaims(i.tenant.id, i.subject, i.scope)),
      ...(permissions === undefined ? {} : { permissions }),
      scope: i.scope,
      ...(i.sid === undefined ? {} : { sid: i.sid }),
      ...(i.amr === undefined ? {} : { amr: [...i.amr] }),
      ...(i.acr === undefined ? {} : { acr: i.acr }),
      ...(i.authTime === undefined ? {} : { auth_time: i.authTime }),
      ...(i.dpopJkt === undefined ? {} : { cnf: { jkt: i.dpopJkt } }),
      ...(i.act === undefined ? {} : { act: { sub: i.act.sub } }),
      ...(i.attestation === undefined
        ? {}
        : { att: i.attestation.platform, att_verdict: i.attestation.verdict }),
    };
    const profile = this.profiles.forClient(i.client, i.tenant);
    const token =
      profile === "classic"
        ? await this.signing.withActiveKey((key) =>
            signAccessToken({
              privateKey: key.privateKey,
              kid: key.kid,
              alg: key.alg,
              issuer: this.config.issuer,
              audience: [...i.audience],
              subject: i.subject,
              tenantId: i.tenant.publicId,
              clientId: i.client.clientId,
              extraClaims,
              ttlSeconds,
              ...(i.ttlSeconds === undefined ? {} : { minTtlSeconds: 60 }),
              now,
              jti,
            }),
          )
        : await this.signProfile(profile, "at+jwt", {
            ...extraClaims,
            tid: i.tenant.publicId,
            client_id: i.client.clientId,
            iss: this.config.issuer,
            sub: i.subject,
            aud: [...i.audience],
            iat: now,
            nbf: now,
            exp: now + ttlSeconds,
            jti,
          });
    return { token, jti, expiresIn: ttlSeconds };
  }

  async issueIdToken(i: IdTokenInput): Promise<string> {
    const now = this.clock.nowSeconds();
    const claims: Record<string, unknown> = {
      ...(await this.mappedClaims(i.client.tenantId, i.subject)),
      iss: this.config.issuer,
      sub: i.subject,
      aud: i.client.clientId,
      iat: now,
      exp: now + this.accessTtl(i.client),
      auth_time: i.authTime,
      sid: i.sid,
      amr: [...i.amr],
      acr: i.acr,
      ...(i.nonce === undefined ? {} : { nonce: i.nonce }),
      ...(i.email === undefined ? {} : { email: i.email }),
    };
    const profile = await this.profiles.forClientRow(i.client);
    if (profile !== "classic") return this.signProfile(profile, "JWT", claims);
    return this.signing.withActiveKey((key) =>
      signJwt({ privateKey: key.privateKey, alg: key.alg, kid: key.kid, typ: "JWT", claims }),
    );
  }

  /**
   * Firma un JWT con un perfil `hybrid` o `pq`. `hybrid` exige la clave ES256 (la spec fija ES256 +
   * ML-DSA-65): con `SIGNING_ALG=RS256` falla cerrado en vez de emitir algo más débil.
   */
  private async signProfile(
    profile: Exclude<PqProfile, "classic">,
    typ: string,
    claims: Readonly<Record<string, unknown>>,
  ): Promise<string> {
    const payload = Buffer.from(JSON.stringify(claims), "utf8");
    if (profile === "pq") {
      return this.signing.withActivePqKey((pq) =>
        signJwsCompact("ML-DSA-65", payload, typ, { pq: { kid: pq.kid, seed: pq.seed } }),
      );
    }
    return this.signing.withActiveKey((es) => {
      if (es.alg !== "ES256") throw new Error("HYBRID_REQUIRES_ES256");
      return this.signing.withActivePqKey((pq) =>
        signJwsCompactPqs(
          payload,
          typ,
          { kid: es.kid, privateKey: es.privateKey },
          { kid: pq.kid, seed: pq.seed },
        ),
      );
    });
  }

  /** Crea un refresh token nuevo y guarda solo su HMAC; devuelve el valor (se muestra una vez). */
  async issueRefreshToken(i: RefreshInput): Promise<string> {
    const token = generateRefreshToken();
    const version = this.keys.ring.activeVersion();
    await this.prisma.refreshToken.create({
      data: {
        tenantId: i.tenantId,
        sessionId: i.sessionId,
        clientId: i.clientId,
        familyId: i.familyId,
        tokenHash: refreshTokenHash(this.keys.ring, version, token),
        masterKeyVersion: version,
        scope: i.scope,
        audience: i.audience,
        dpopJkt: i.dpopJkt,
        expiresAt: i.expiresAt,
      },
    });
    return token;
  }
}
