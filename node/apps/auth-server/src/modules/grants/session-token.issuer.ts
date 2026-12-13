// Emisión de los tokens de una sesión de usuario ya autenticada. Patrón: servicio compartido por los
// grants que terminan en una sesión (authorization_code y device_code): access token (con el perfil de
// firma del cliente), refresh token si el cliente lo tiene habilitado e ID token si el scope pide
// `openid`. Un solo lugar para que ambos grants entreguen exactamente lo mismo.
import { Inject, Injectable } from "@nestjs/common";
import type { Session, User } from "@prisma/client";
import { randomUuid } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { sessionAcr } from "../mfa/acr";
import { parseScopes } from "../oauth/params";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import type { GrantContext, TokenResult } from "./grant";

/** Lo que el grant concedió: scope, audiencia y, si aplica, el `nonce` y la ligadura DPoP. */
export interface SessionGrant {
  readonly scope: string;
  readonly audience: string | null;
  readonly nonce: string | null;
  readonly dpopJkt: string | null;
}

@Injectable()
export class SessionTokenIssuer {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly issuer: TokenIssuerService,
  ) {}

  async issueForSession(
    ctx: Pick<GrantContext, "client" | "tenant" | "dpopJkt">,
    row: SessionGrant,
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
