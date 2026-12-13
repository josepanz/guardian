// Emisión de tokens. Patrón: facade sobre el core — el access token (JWT `at+jwt`) se firma con
// `signAccessToken` y la clave activa de `SigningKeysService` (desenvuelta de GKB-1 solo para
// firmar); el id_token con `signJwt`; el refresh opaco con `generateRefreshToken` y se guarda su
// HMAC. Los claims siguen TOKENS §1: iss sub aud exp iat nbf jti tid client_id (+ sid scope amr
// acr auth_time cnf act). El TTL se acota a 300..min(900, ACCESS_TOKEN_MAX_TTL_SECONDS).
import { Inject, Injectable } from "@nestjs/common";
import type { Client, Tenant } from "@prisma/client";
import {
  generateRefreshToken,
  randomUuid,
  refreshTokenHash,
  signAccessToken,
  signJwt,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { emittableClaims, type MappedClaims } from "../jit/map-rules";
import { SigningKeysService } from "../signing-keys/signing-keys.service";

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

  async issueAccessToken(i: AccessTokenInput): Promise<IssuedAccessToken> {
    const now = this.clock.nowSeconds();
    const ttlSeconds = this.accessTtl(i.client);
    const jti = randomUuid();
    const extraClaims: Record<string, unknown> = {
      ...(await this.mappedClaims(i.tenant.id, i.subject)),
      scope: i.scope,
      ...(i.sid === undefined ? {} : { sid: i.sid }),
      ...(i.amr === undefined ? {} : { amr: [...i.amr] }),
      ...(i.acr === undefined ? {} : { acr: i.acr }),
      ...(i.authTime === undefined ? {} : { auth_time: i.authTime }),
      ...(i.dpopJkt === undefined ? {} : { cnf: { jkt: i.dpopJkt } }),
      ...(i.act === undefined ? {} : { act: { sub: i.act.sub } }),
    };
    const token = await this.signing.withActiveKey((key) =>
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
        now,
        jti,
      }),
    );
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
    return this.signing.withActiveKey((key) =>
      signJwt({ privateKey: key.privateKey, alg: key.alg, kid: key.kid, typ: "JWT", claims }),
    );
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
