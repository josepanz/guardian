// UserInfo (OIDC Core §5.3). Patrón: servicio de consulta protegido por access token propio. El
// token llega por `Authorization` (Bearer o DPoP) o, en modo BFF, por la cookie `__Host-gdn_at`
// (lectura: método seguro, sin CSRF). Debe llevar el issuer en `aud` (se agrega con el scope
// `openid`), `openid` en el scope y, si está ligado por DPoP, una prueba con `ath` y el mismo jkt.
import { Inject, Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { attributeClaims } from "../attributes/attribute-rules";
import { AttributesService } from "../attributes/attributes.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import { TenantService } from "../tenants/tenant.service";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";
import { DpopService } from "../tokens/dpop.service";

export interface UserinfoRequest {
  readonly method: string;
  readonly authorization: string | undefined;
  readonly dpopHeader: string | readonly string[] | undefined;
  readonly cookieHeader: string | undefined;
}

@Injectable()
export class UserinfoService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly verifier: AccessTokenVerifierService,
    private readonly dpop: DpopService,
    private readonly cookies: SessionCookiesService,
    private readonly tenants: TenantService,
    private readonly prisma: PrismaService,
    private readonly attributes: AttributesService,
  ) {}

  private extract(req: UserinfoRequest): { token: string; scheme: "bearer" | "dpop" | "cookie" } {
    const m = /^(Bearer|DPoP) (\S+)$/i.exec(req.authorization ?? "");
    if (m?.[2] !== undefined) {
      return { token: m[2], scheme: m[1]?.toLowerCase() === "dpop" ? "dpop" : "bearer" };
    }
    const cookie = this.cookies.read(req.cookieHeader).access;
    if (cookie !== undefined) return { token: cookie, scheme: "cookie" };
    throw new OAuthError("invalid_token", {
      reason: "NO_TOKEN",
      wwwAuthenticate: 'Bearer realm="guardian"',
    });
  }

  async get(req: UserinfoRequest): Promise<Record<string, unknown>> {
    const { token, scheme } = this.extract(req);
    const claims = await this.verifier.verify(token, this.config.issuer);
    if (claims.jkt !== undefined) {
      let jkt: string | undefined;
      try {
        jkt = await this.dpop.validate({
          method: req.method,
          path: "/userinfo",
          dpopHeader: req.dpopHeader,
          accessToken: token,
        });
      } catch (e) {
        // En un recurso protegido, una prueba inválida es 401 (RFC 9449 §7.1), no 400.
        if (e instanceof OAuthError && e.oauthCode === "invalid_dpop_proof") {
          throw new OAuthError("invalid_token", {
            reason: e.reason,
            wwwAuthenticate: 'DPoP error="invalid_dpop_proof"',
          });
        }
        throw e;
      }
      if (scheme !== "dpop" || jkt !== claims.jkt) {
        throw new OAuthError("invalid_token", {
          reason: "DPOP_BINDING",
          wwwAuthenticate: 'DPoP error="invalid_token"',
        });
      }
    } else if (scheme === "dpop") {
      throw new OAuthError("invalid_token", { reason: "DPOP_UNBOUND_TOKEN" });
    }
    if (!claims.scope.includes("openid")) {
      throw new OAuthError("insufficient_scope", {
        reason: "NO_OPENID_SCOPE",
        wwwAuthenticate: 'Bearer error="insufficient_scope", scope="openid"',
      });
    }
    const tenant = await this.tenants.findActiveByPublicId(claims.tenantPublicId);
    const user =
      tenant === null
        ? null
        : await this.prisma.user.findFirst({
            where: { publicId: claims.token.sub, tenantId: tenant.id, deletedAt: null },
          });
    if (user?.status !== "active") {
      throw new OAuthError("invalid_token", { reason: "USER_INACTIVE" });
    }
    // Atributos extensibles (oleada 22): solo bajo `ext` y según el scope del token, como en el access token.
    const ext = attributeClaims(
      await this.attributes.defs(user.tenantId, "user"),
      user.attributes,
      new Set(claims.scope),
      this.config.mapping.allowedClaims,
    );
    return {
      ...ext,
      sub: user.publicId,
      ...(claims.scope.includes("email")
        ? { email: user.email, email_verified: user.emailVerified }
        : {}),
      ...(claims.scope.includes("profile") && user.displayName !== null
        ? { name: user.displayName }
        : {}),
    };
  }
}
