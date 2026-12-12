// Verificación de access tokens emitidos por este servidor (userinfo, introspección, token
// exchange, cookie BFF). Patrón: facade sobre `verifyAccessTokenStrict` del core con la JWKS
// propia + dos chequeos de estado que la firma no cubre: `jti` revocado y sesión viva.
// Cualquier fallo es `invalid_token` genérico; el código del core queda en `reason`.
import { Inject, Injectable } from "@nestjs/common";
import {
  GuardianError,
  verifyAccessTokenStrict,
  type VerifiedAccessToken,
} from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { SessionService } from "../session/session.service";
import { SigningKeysService } from "../signing-keys/signing-keys.service";

export interface AccessClaims {
  readonly token: VerifiedAccessToken;
  readonly tenantPublicId: string;
  readonly clientId: string;
  readonly sid: string | undefined;
  readonly scope: readonly string[];
  readonly jkt: string | undefined;
  readonly exp: number;
  /** Nivel de autenticación y su instante (RFC 9470); `undefined` si el token no los lleva. */
  readonly acr: string | undefined;
  readonly authTime: number | undefined;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

@Injectable()
export class AccessTokenVerifierService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly signing: SigningKeysService,
    private readonly clock: ClockService,
    private readonly prisma: PrismaService,
    private readonly sessions: SessionService,
  ) {}

  /** Verifica firma, claims y estado; `audience` es la que el llamador exige en `aud`. */
  async verify(token: string, audience: string): Promise<AccessClaims> {
    const { keys } = await this.signing.getJwks();
    let verified: VerifiedAccessToken;
    try {
      verified = verifyAccessTokenStrict({
        token,
        jwks: keys,
        issuer: this.config.issuer,
        audience,
        now: this.clock.nowSeconds(),
        leeway: this.config.signing.clockSkewSeconds,
      });
    } catch (e) {
      throw new OAuthError("invalid_token", {
        reason: e instanceof GuardianError ? `TOKEN_${e.code}` : "TOKEN_INVALID",
        wwwAuthenticate: 'Bearer error="invalid_token"',
      });
    }
    const claims = verified.claims;
    const revoked = await this.prisma.revokedToken.findFirst({ where: { jti: verified.jti } });
    const sid = str(claims.sid);
    const session = sid === undefined ? null : await this.sessions.findActive(sid);
    if (revoked !== null || (sid !== undefined && session === null)) {
      throw new OAuthError("invalid_token", {
        reason: revoked === null ? "TOKEN_SESSION_REVOKED" : "TOKEN_REVOKED",
        wwwAuthenticate: 'Bearer error="invalid_token"',
      });
    }
    const cnf: unknown = claims.cnf;
    const jkt = typeof cnf === "object" && cnf !== null && "jkt" in cnf ? str(cnf.jkt) : undefined;
    return {
      token: verified,
      tenantPublicId: str(claims.tid) ?? "",
      clientId: str(claims.client_id) ?? "",
      sid,
      scope: (str(claims.scope) ?? "").split(" ").filter((s) => s !== ""),
      jkt,
      exp: typeof claims.exp === "number" ? claims.exp : 0,
      acr: str(claims.acr),
      authTime: typeof claims.auth_time === "number" ? claims.auth_time : undefined,
    };
  }

  /**
   * Verifica un access token propio sin imponer una audiencia concreta (introspección, logout,
   * cookie BFF). Las `aud` se leen sin verificar SOLO para elegir contra cuál comprobar; la
   * firma, el emisor y el resto de las reglas las valida `verify`.
   */
  async verifyAnyAudience(token: string): Promise<AccessClaims> {
    const payload = token.split(".")[1] ?? "";
    let audiences: string[] = [];
    try {
      const parsed: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
      const aud =
        typeof parsed === "object" && parsed !== null
          ? (parsed as { aud?: unknown }).aud
          : undefined;
      audiences = (Array.isArray(aud) ? aud : [aud]).filter(
        (a): a is string => typeof a === "string",
      );
    } catch {
      audiences = [];
    }
    let last: unknown;
    for (const audience of audiences) {
      try {
        return await this.verify(token, audience);
      } catch (e) {
        last = e;
      }
    }
    throw last instanceof OAuthError
      ? last
      : new OAuthError("invalid_token", { reason: "TOKEN_NO_AUDIENCE" });
  }
}
