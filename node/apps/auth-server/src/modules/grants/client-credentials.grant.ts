// Grant `client_credentials` (RFC 6749 §4.4). Patrón: strategy. Solo clientes confidenciales
// autenticados; el scope y la audiencia salen del registro del cliente. Sin refresh token ni
// id_token (no hay usuario). `sub` es el client_id.
import { Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { resolveAudience, resolveScope } from "../oauth/resolve";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";

@Injectable()
export class ClientCredentialsGrant extends GrantHandler {
  readonly grantType = GRANT.clientCredentials;

  constructor(private readonly issuer: TokenIssuerService) {
    super();
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    if (client.type !== "confidential" || ctx.method === "none") {
      throw new OAuthError("unauthorized_client", { reason: "PUBLIC_CLIENT_CREDENTIALS" });
    }
    const scope = resolveScope(params.get("scope"), client.scopes);
    const audience = resolveAudience(client, params);
    const issued = await this.issuer.issueAccessToken({
      client,
      tenant,
      subject: client.clientId,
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
