// Introspección de tokens (RFC 7662). Patrón: servicio de consulta con aislamiento por tenant —
// solo clientes confidenciales autenticados, y solo ven tokens de SU tenant; todo lo demás
// (desconocido, vencido, revocado, de otro tenant) responde el mismo `{active:false}` (BOLA).
import { Injectable } from "@nestjs/common";
import type { Tenant } from "@prisma/client";
import { GuardianError, refreshTokenHash } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";

export type IntrospectionResult = { readonly active: false } | Readonly<Record<string, unknown>>;

@Injectable()
export class IntrospectionService {
  constructor(
    private readonly verifier: AccessTokenVerifierService,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  async introspect(tenant: Tenant, token: string): Promise<IntrospectionResult> {
    if (token.startsWith("grt1_")) return this.refresh(tenant, token);
    try {
      const c = await this.verifier.verifyAnyAudience(token);
      if (c.tenantPublicId !== tenant.publicId) return { active: false };
      const claims = c.token.claims;
      return {
        active: true,
        scope: c.scope.join(" "),
        client_id: c.clientId,
        token_type: c.jkt === undefined ? "Bearer" : "DPoP",
        exp: claims.exp,
        iat: claims.iat,
        nbf: claims.nbf,
        sub: claims.sub,
        aud: claims.aud,
        iss: claims.iss,
        jti: claims.jti,
        ...(c.sid === undefined ? {} : { sid: c.sid }),
        ...(c.jkt === undefined ? {} : { cnf: { jkt: c.jkt } }),
        ...(claims.act === undefined ? {} : { act: claims.act }),
        ...(Array.isArray(claims.permissions) ? { permissions: claims.permissions } : {}),
      };
    } catch {
      return { active: false };
    }
  }

  private async refresh(tenant: Tenant, token: string): Promise<IntrospectionResult> {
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
      if (e instanceof GuardianError) return { active: false };
      throw e;
    }
    const row = await this.prisma.refreshToken.findFirst({
      where: { tokenHash: { in: hashes }, tenantId: tenant.id },
    });
    const now = this.clock.nowDate().getTime();
    if (row?.usedAt !== null || row.revokedAt !== null || row.expiresAt.getTime() <= now) {
      return { active: false };
    }
    const [session, client] = await Promise.all([
      this.prisma.session.findFirst({ where: { id: row.sessionId, revokedAt: null } }),
      this.prisma.client.findFirst({ where: { id: row.clientId } }),
    ]);
    const user =
      session === null ? null : await this.prisma.user.findFirst({ where: { id: session.userId } });
    if (session === null || client === null || user === null) return { active: false };
    return {
      active: true,
      scope: row.scope,
      client_id: client.clientId,
      token_type: "refresh_token",
      exp: Math.floor(row.expiresAt.getTime() / 1000),
      sub: user.publicId,
    };
  }
}
