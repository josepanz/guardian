// Grant `authorization_code` (RFC 6749 §4.1 + PKCE RFC 7636). Patrón: strategy.
// Orden: código existente y del cliente -> reuso (revoca todo lo emitido) -> vencimiento ->
// redirect_uri idéntico -> PKCE S256 -> ligadura DPoP -> consumo ATÓMICO
// (`updateMany where usedAt is null`: si count = 0 otro request ganó la carrera = reuso).
import { Injectable } from "@nestjs/common";
import { pkceS256Verify } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { SessionService } from "../session/session.service";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";
import { SessionTokenIssuer } from "./session-token.issuer";

@Injectable()
export class AuthorizationCodeGrant extends GrantHandler {
  readonly grantType = GRANT.authorizationCode;

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly sessions: SessionService,
    private readonly tokens: SessionTokenIssuer,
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
      await this.sessions.revoke(row.sessionId, "reuse_detected");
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
      await this.sessions.revoke(row.sessionId, "reuse_detected");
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
    return this.tokens.issueForSession(ctx, row, session, user);
  }
}
