// Revocación de tokens (RFC 7009). Patrón: servicio idempotente — responde igual exista o no el
// token (200), y solo el cliente al que se emitió puede revocarlo. Un refresh revoca la familia
// y la sesión; un access token (JWT) entra a la lista de `jti` revocados hasta su `exp`.
import { Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { GuardianError, refreshTokenHash } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { isUniqueViolation } from "./jti.service";
import { SessionService } from "../session/session.service";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";

@Injectable()
export class RevocationService {
  constructor(
    private readonly verifier: AccessTokenVerifierService,
    private readonly sessions: SessionService,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  async revoke(caller: Client, token: string): Promise<void> {
    if (token.startsWith("grt1_")) return this.revokeRefresh(caller, token);
    let claims;
    try {
      claims = await this.verifier.verifyAnyAudience(token);
    } catch {
      return; // desconocido o ya inválido: nada que revocar
    }
    if (claims.clientId !== caller.clientId) return;
    try {
      await this.prisma.revokedToken.create({
        data: {
          jti: claims.token.jti,
          tenantId: caller.tenantId,
          expiresAt: new Date(claims.exp * 1000),
        },
      });
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
    }
  }

  private async revokeRefresh(caller: Client, token: string): Promise<void> {
    const ring = this.keys.ring;
    const hashes: string[] = [];
    try {
      for (const v of ring.versions()) {
        const st = ring.stateOf(v);
        if (st === "active" || st === "verify-only") {
          hashes.push(refreshTokenHash(ring, v, token, "validate"));
        }
      }
    } catch (e) {
      if (e instanceof GuardianError) return;
      throw e;
    }
    const row = await this.prisma.refreshToken.findFirst({
      where: { tokenHash: { in: hashes }, clientId: caller.id },
    });
    if (row === null) return;
    await this.prisma.refreshToken.updateMany({
      where: { familyId: row.familyId, revokedAt: null },
      data: { revokedAt: this.clock.nowDate() },
    });
    await this.sessions.revoke(row.sessionId, "token_revoked");
  }
}
