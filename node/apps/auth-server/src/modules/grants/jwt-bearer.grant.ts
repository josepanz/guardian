// Grant `jwt-bearer` (RFC 7523 §2.1): un JWT de un emisor externo registrado se canjea por un
// access token propio. Patrón: strategy sobre `TrustedIssuerService`. Reglas: la audiencia del
// JWT es ESTE servidor (issuer o endpoint de token), `jti` obligatorio y de un solo uso por
// emisor, firma con la JWKS registrada y el cliente autorizado por el emisor. Sin refresh token
// (RFC 7523 §4). El usuario se resuelve por `externalId` en el tenant del cliente; no hay JIT
// (oleada 6).
import { Inject, Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { JtiService } from "../oauth/jti.service";
import { resolveAudience, resolveScope } from "../oauth/resolve";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";
import { TrustedIssuerService } from "./trusted-issuer.service";

@Injectable()
export class JwtBearerGrant extends GrantHandler {
  readonly grantType = GRANT.jwtBearer;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly trusted: TrustedIssuerService,
    private readonly jti: JtiService,
    private readonly issuer: TokenIssuerService,
  ) {
    super();
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    if (client.type !== "confidential" || ctx.method === "none") {
      throw new OAuthError("unauthorized_client", { reason: "PUBLIC_JWT_BEARER" });
    }
    const assertion = await this.trusted.verify(params.require("assertion"), client);
    const accepted = [this.config.issuer, `${this.config.issuer}/oauth2/token`];
    if (!assertion.audiences.some((a) => accepted.includes(a))) {
      throw new OAuthError("invalid_grant", { reason: "ASSERTION_AUD" });
    }
    const jti = assertion.payload.jti;
    const exp = assertion.payload.exp;
    if (typeof jti !== "string" || jti === "" || typeof exp !== "number") {
      throw new OAuthError("invalid_grant", { reason: "ASSERTION_CLAIMS" });
    }
    const fresh = await this.jti.consume(
      `jwt-bearer:${assertion.issuer.publicId}`,
      jti,
      new Date((exp + this.config.signing.clockSkewSeconds) * 1000),
    );
    if (!fresh) throw new OAuthError("invalid_grant", { reason: "ASSERTION_REPLAY" });

    const user = await this.trusted.resolveUser(assertion, client);
    const scope = resolveScope(params.get("scope"), client.scopes);
    const audience = resolveAudience(client, params);
    const issued = await this.issuer.issueAccessToken({
      client,
      tenant,
      subject: user.publicId,
      audience,
      scope,
      dpopJkt: ctx.dpopJkt,
    });
    return {
      accessToken: issued.token,
      tokenType: ctx.dpopJkt === undefined ? "Bearer" : "DPoP",
      expiresIn: issued.expiresIn,
      scope,
    };
  }
}
