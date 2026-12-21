// Grant `refresh_token` con rotación y detección de reuso ATÓMICA. Patrón: strategy sobre
// `rotateRefreshToken` del core (TOKENS §2): `markUsed` = `updateMany where usedAt is null`; si
// afecta 0 filas es reuso -> se revoca la familia (y la sesión: ningún access token ligado sigue
// vivo) y se audita. El token por cookie (BFF) exige CSRF y Origin ANTES de consumirlo, para que
// un request cross-site no pueda quemar el token. Scope: solo se puede reducir; DPoP: si el
// token quedó ligado a una clave, la prueba debe ser de la misma clave.
import { Inject, Injectable } from "@nestjs/common";
import {
  GuardianError,
  generateRefreshToken,
  refreshTokenHash,
  rotateRefreshToken,
} from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { isSubset, parseScopes } from "../oauth/params";
import { CsrfService } from "../session/csrf.service";
import { SessionService } from "../session/session.service";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { sessionAcr } from "../mfa/acr";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";
import { PrismaRefreshStore } from "./prisma-refresh.store";

@Injectable()
export class RefreshTokenGrant extends GrantHandler {
  readonly grantType = GRANT.refreshToken;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly sessions: SessionService,
    private readonly issuer: TokenIssuerService,
    private readonly csrf: CsrfService,
    private readonly audit: AuditService,
  ) {
    super();
  }

  private invalid(reason: string): never {
    throw new OAuthError("invalid_grant", { reason });
  }

  /** Hashes del token presentado, uno por versión de master key vigente. */
  private candidates(token: string): { hash: string; version: number }[] {
    const ring = this.keys.ring;
    const out: { hash: string; version: number }[] = [];
    for (const version of ring.versions()) {
      const state = ring.stateOf(version);
      if (state !== "active" && state !== "verify-only") continue;
      try {
        out.push({ hash: refreshTokenHash(ring, version, token, "validate"), version });
      } catch (e) {
        if (e instanceof GuardianError && e.code === "BAD_FORMAT")
          return this.invalid("BAD_FORMAT");
        throw e;
      }
    }
    return out;
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    const token = ctx.cookieRefresh?.token ?? params.require("refresh_token");
    const candidates = this.candidates(token);
    const row = await this.prisma.refreshToken.findFirst({
      where: { tokenHash: { in: candidates.map((c) => c.hash) }, clientId: client.id },
    });
    if (row === null) return this.invalid("REFRESH_UNKNOWN");
    const session = await this.prisma.session.findFirst({ where: { id: row.sessionId } });
    if (session === null) return this.invalid("SESSION_UNKNOWN");

    if (ctx.cookieRefresh !== undefined) {
      this.csrf.assertRequest(ctx.cookieRefresh.csrf, session.publicId, [
        ...client.allowedOrigins,
        this.csrf.issuerOrigin(),
      ]);
    }
    const requested = params.get("scope");
    const rowScopes = parseScopes(row.scope);
    const scopes = requested === undefined ? rowScopes : parseScopes(requested);
    if (!isSubset(scopes, rowScopes))
      throw new OAuthError("invalid_scope", { reason: "SCOPE_WIDENED" });
    if (row.dpopJkt !== null && row.dpopJkt !== ctx.dpopJkt) return this.invalid("DPOP_MISMATCH");

    const version =
      candidates.find((c) => c.hash === row.tokenHash)?.version ?? row.masterKeyVersion;
    const nextToken = generateRefreshToken();
    const now = this.clock.nowDate();
    const store = new PrismaRefreshStore(this.prisma, {
      tenantId: tenant.id,
      sessionId: session.id,
      clientId: client.id,
      scope: scopes.join(" "),
      audience: row.audience,
      dpopJkt: row.dpopJkt,
      version: this.keys.ring.activeVersion(),
      expiresAt: session.expiresAt,
      sessionCreatedAt: Math.floor(session.createdAt.getTime() / 1000),
      now,
    });
    try {
      await rotateRefreshToken({
        ring: this.keys.ring,
        version,
        nextVersion: this.keys.ring.activeVersion(),
        store,
        token,
        nextToken,
        now: Math.floor(now.getTime() / 1000),
        absoluteTtl: client.refreshAbsoluteTtlSeconds,
        idleTtl: client.refreshIdleTtlSeconds,
      });
    } catch (e) {
      const code = e instanceof GuardianError ? e.code : "ROTATE_ERROR";
      if (code === "REUSE_DETECTED") {
        await this.sessions.revoke(session.id, "reuse_detected");
        await this.audit.recordSafe({
          scope: `tenant:${tenant.publicId}`,
          tenantId: tenant.id,
          actor: `client:${client.clientId}`,
          action: "refresh.reuse",
          resource: `session:${session.id}`,
          outcome: "denied",
          reason: "REFRESH_REUSED_FAMILY_REVOKED",
        });
      }
      return this.invalid(code);
    }

    const user = await this.prisma.user.findFirst({
      where: { id: session.userId, deletedAt: null },
    });
    const live = await this.sessions.findActive(session.publicId, tenant.id);
    if (user?.status !== "active" || live === null) return this.invalid("SESSION_INACTIVE");
    const audience = row.audience === null ? [...client.audiences] : [row.audience];
    const aud = rowScopes.includes("openid") ? [...audience, this.config.issuer] : audience;
    const issued = await this.issuer.issueAccessToken({
      client,
      tenant,
      subject: user.publicId,
      audience: aud,
      scope: scopes.join(" "),
      sid: session.publicId,
      amr: session.amr,
      acr: sessionAcr(session),
      authTime: Math.floor(session.authTime.getTime() / 1000),
      dpopJkt: row.dpopJkt ?? undefined,
    });
    return {
      accessToken: issued.token,
      tokenType: row.dpopJkt === null ? "Bearer" : "DPoP",
      expiresIn: issued.expiresIn,
      scope: scopes.join(" "),
      refreshToken: nextToken,
      refreshExpiresIn: Math.max(
        0,
        Math.floor((session.expiresAt.getTime() - now.getTime()) / 1000),
      ),
      sid: session.publicId,
    };
  }
}
