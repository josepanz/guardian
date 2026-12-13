// Grant `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628 §3.4-§3.5). Patrón: strategy +
// polling con backoff impuesto por el servidor. Orden: `device_code` existente y del cliente ->
// vencimiento (`expired_token`) -> rechazo (`access_denied`) -> frecuencia (`slow_down`: el intervalo
// sube 5 s y queda guardado) -> pendiente (`authorization_pending`) -> aprobada: consumo ATÓMICO
// (`updateMany where status = approved`) y emisión de los tokens de la sesión del usuario que aprobó.
// El `device_code` es un secreto de un solo canje: una vez `consumed` no vuelve a servir.
import { Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";
import { SessionTokenIssuer } from "./session-token.issuer";

/** Cuánto sube el intervalo por cada `slow_down` (RFC 8628 §3.5). */
const SLOW_DOWN_STEP_SECONDS = 5;

@Injectable()
export class DeviceCodeGrant extends GrantHandler {
  readonly grantType = GRANT.deviceCode;

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly tokens: SessionTokenIssuer,
  ) {
    super();
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, params } = ctx;
    const code = params.require("device_code");
    const hashes = this.opaque.candidates("device-code", code).map((c) => c.hash);
    const row = await this.prisma.deviceAuthorization.findFirst({
      where: { deviceCodeHash: { in: hashes }, clientId: client.id },
    });
    if (row === null || row.status === "consumed") {
      throw new OAuthError("invalid_grant", { reason: "DEVICE_CODE_UNKNOWN" });
    }
    const now = this.clock.nowDate();
    if (row.expiresAt.getTime() <= now.getTime()) {
      throw new OAuthError("expired_token", { reason: "DEVICE_CODE_EXPIRED" });
    }
    if (row.status === "denied") {
      // RFC 8628 §3.5: `access_denied` también va como 400.
      throw new OAuthError("access_denied", { reason: "DEVICE_DENIED", status: 400 });
    }
    if (row.status === "pending") {
      const tooFast =
        row.lastPolledAt !== null &&
        now.getTime() - row.lastPolledAt.getTime() < row.intervalSeconds * 1000;
      await this.prisma.deviceAuthorization.update({
        where: { id: row.id },
        data: {
          lastPolledAt: now,
          ...(tooFast ? { intervalSeconds: { increment: SLOW_DOWN_STEP_SECONDS } } : {}),
        },
      });
      throw new OAuthError(tooFast ? "slow_down" : "authorization_pending", {
        reason: tooFast ? "DEVICE_SLOW_DOWN" : "DEVICE_PENDING",
      });
    }
    // approved: un solo canje, aunque lleguen dos requests a la vez
    const consumed = await this.prisma.deviceAuthorization.updateMany({
      where: { id: row.id, status: "approved" },
      data: { status: "consumed" },
    });
    if (consumed.count === 0 || row.sessionId === null) {
      throw new OAuthError("invalid_grant", { reason: "DEVICE_CODE_RACE_LOST" });
    }
    const session = await this.prisma.session.findFirst({
      where: { id: row.sessionId, revokedAt: null },
    });
    const user =
      session === null || session.expiresAt.getTime() <= now.getTime()
        ? null
        : await this.prisma.user.findFirst({ where: { id: session.userId, deletedAt: null } });
    if (session === null || user?.status !== "active") {
      throw new OAuthError("invalid_grant", { reason: "SESSION_INACTIVE" });
    }
    return this.tokens.issueForSession(
      ctx,
      { scope: row.scope, audience: row.audience, nonce: null, dpopJkt: null },
      session,
      user,
    );
  }
}
