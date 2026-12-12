// Grant `authorization_code` (RFC 6749 §4.1 + PKCE RFC 7636). Patrón: strategy.
// Orden: código existente y del cliente -> reuso (revoca todo lo emitido) -> vencimiento ->
// redirect_uri idéntico -> PKCE S256 -> ligadura DPoP -> consumo ATÓMICO
// (`updateMany where usedAt is null`: si count = 0 otro request ganó la carrera = reuso).
import { Inject, Injectable } from "@nestjs/common";
import type { Session, User } from "@prisma/client";
import { pkceS256Verify, randomUuid } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { parseScopes } from "../oauth/params";
import { SessionService } from "../session/session.service";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { sessionAcr } from "../mfa/acr";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";

@Injectable()
export class AuthorizationCodeGrant extends GrantHandler {
  readonly grantType = GRANT.authorizationCode;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly sessions: SessionService,
    private readonly issuer: TokenIssuerService,
    private readonly audit: AuditService,
  ) {
    super();
  }

  private invalid(reason: string): never {
    throw new OAuthError("invalid_grant", { reason });
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    const code = params.require("code");
    const verifier = params.require("code_verifier");
    const redirectUri = params.get("redirect_uri");
    const hashes = this.opaque.candidates("code", code).map((c) => c.hash);
    const row = await this.prisma.authorizationCode.findFirst({
      where: { codeHash: { in: hashes }, clientId: client.id },
    });
    if (row === null) return this.invalid("CODE_UNKNOWN");
    const now = this.clock.nowDate();
    const scope = {
      tenant: `tenant:${tenant.publicId}`,
      actor: `client:${client.clientId}`,
    };
    if (row.usedAt !== null) {
      await this.sessions.revoke(row.sessionId);
      await this.audit.recordSafe({
        scope: scope.tenant,
        tenantId: tenant.id,
        actor: scope.actor,
        action: "code.reuse",
        resource: `session:${row.sessionId}`,
        outcome: "denied",
        reason: "CODE_REUSED_SESSION_REVOKED",
      });
      return this.invalid("CODE_REUSED");
    }
    if (row.expiresAt.getTime() <= now.getTime()) return this.invalid("CODE_EXPIRED");
    if (redirectUri !== row.redirectUri) return this.invalid("REDIRECT_URI_MISMATCH");
    if (!pkceS256Verify(verifier, row.codeChallenge)) return this.invalid("PKCE_MISMATCH");
    if (row.dpopJkt !== null && row.dpopJkt !== ctx.dpopJkt) return this.invalid("DPOP_MISMATCH");

    // Consumo atómico: solo una solicitud concurrente gana.
    const consumed = await this.prisma.authorizationCode.updateMany({
      where: { id: row.id, usedAt: null },
      data: { usedAt: now },
    });
    if (consumed.count === 0) {
      await this.sessions.revoke(row.sessionId);
      return this.invalid("CODE_RACE_LOST");
    }

    const session = await this.prisma.session.findFirst({
      where: { id: row.sessionId, revokedAt: null },
    });
    const user =
      session === null || session.expiresAt.getTime() <= now.getTime()
        ? null
        : await this.prisma.user.findFirst({ where: { id: session.userId, deletedAt: null } });
    if (session === null || user?.status !== "active") return this.invalid("SESSION_INACTIVE");
    return this.issue(ctx, row, session, user);
  }

  private async issue(
    ctx: GrantContext,
    row: { scope: string; audience: string | null; nonce: string | null; dpopJkt: string | null },
    session: Session,
    user: User,
  ): Promise<TokenResult> {
    const { client } = ctx;
    const sid = session.publicId;
    const authTime = Math.floor(session.authTime.getTime() / 1000);
    const audience = row.audience === null ? [...client.audiences] : [row.audience];
    const scopes = parseScopes(row.scope);
    // `openid` agrega el issuer a `aud` para que el access token sirva en /userinfo.
    const aud = scopes.includes("openid") ? [...audience, this.config.issuer] : audience;
    const jkt = row.dpopJkt ?? ctx.dpopJkt;
    const issued = await this.issuer.issueAccessToken({
      client,
      tenant: ctx.tenant,
      subject: user.publicId,
      audience: aud,
      scope: row.scope,
      sid,
      amr: session.amr,
      acr: sessionAcr(session),
      authTime,
      dpopJkt: jkt,
    });
    const refresh = client.grantTypes.includes("refresh_token")
      ? await this.issuer.issueRefreshToken({
          tenantId: ctx.tenant.id,
          sessionId: session.id,
          clientId: client.id,
          familyId: randomUuid(),
          scope: row.scope,
          audience: row.audience,
          dpopJkt: jkt ?? null,
          expiresAt: session.expiresAt,
        })
      : undefined;
    const idToken = scopes.includes("openid")
      ? await this.issuer.issueIdToken({
          client,
          subject: user.publicId,
          sid,
          nonce: row.nonce ?? undefined,
          amr: session.amr,
          acr: sessionAcr(session),
          authTime,
          ...(scopes.includes("email") ? { email: user.email } : {}),
        })
      : undefined;
    return {
      accessToken: issued.token,
      tokenType: jkt === undefined ? "Bearer" : "DPoP",
      expiresIn: issued.expiresIn,
      scope: row.scope,
      sid,
      ...(refresh === undefined
        ? {}
        : { refreshToken: refresh, refreshExpiresIn: client.refreshAbsoluteTtlSeconds }),
      ...(idToken === undefined ? {} : { idToken }),
    };
  }
}
