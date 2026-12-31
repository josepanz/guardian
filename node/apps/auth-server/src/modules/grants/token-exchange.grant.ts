// Grant `token-exchange` (RFC 8693) con semántica de DELEGACIÓN. Patrón: strategy.
//  - `subject_token`: un access token de este servidor (verificado con la JWKS propia, con una
//    audiencia del cliente) o un JWT de un emisor externo registrado (`TrustedIssuer`).
//  - `actor_token` (opcional): access token propio de quien actúa; sin él, actúa el cliente.
//  - El token emitido lleva `act: { sub }`, solo reduce el scope (nunca lo amplía) y su audiencia
//    debe estar registrada en el cliente. `audience`/`resource` pueden repetirse (RFC 8693 §2.1):
//    el token sale con TODAS en `aud` y si una no está registrada se rechaza todo (`invalid_target`).
//    El scope es uno solo para todas (no se calcula por recurso) y, si `aud` nombra más de un recurso
//    registrado, el token no lleva `permissions` (nunca se mezclan permisos de dos APIs).
//    No emite refresh token. Solo `access_token` como tipo
//    pedido. El tenant del token entrante debe ser el del cliente (aislamiento multi-tenant).
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { isSubset, parseScopes } from "../oauth/params";
import { resolveAudiences } from "../oauth/resolve";
import {
  AccessTokenVerifierService,
  type AccessClaims,
} from "../tokens/access-token-verifier.service";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";
import { TrustedIssuerService } from "./trusted-issuer.service";

export const TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token";
export const TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt";

@Injectable()
export class TokenExchangeGrant extends GrantHandler {
  readonly grantType = GRANT.tokenExchange;

  constructor(
    private readonly verifier: AccessTokenVerifierService,
    private readonly trusted: TrustedIssuerService,
    private readonly issuer: TokenIssuerService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {
    super();
  }

  private invalid(reason: string): never {
    throw new OAuthError("invalid_grant", { reason });
  }

  /** Access token propio válido para alguna audiencia del cliente, o `undefined` si no lo es. */
  private async verifyOwn(token: string, client: Client): Promise<AccessClaims | undefined> {
    for (const audience of client.audiences) {
      try {
        return await this.verifier.verify(token, audience);
      } catch {
        // no es válido para esta audiencia: se prueba la siguiente
      }
    }
    return undefined;
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    if (client.type !== "confidential" || ctx.method === "none") {
      throw new OAuthError("unauthorized_client", { reason: "PUBLIC_TOKEN_EXCHANGE" });
    }
    const subjectToken = params.require("subject_token");
    const subjectType = params.require("subject_token_type");
    if (![TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT].includes(subjectType)) {
      throw new OAuthError("invalid_request", { reason: "SUBJECT_TOKEN_TYPE" });
    }
    const requestedType = params.get("requested_token_type");
    if (requestedType !== undefined && requestedType !== TOKEN_TYPE_ACCESS) {
      throw new OAuthError("invalid_request", { reason: "REQUESTED_TOKEN_TYPE" });
    }
    const audience = resolveAudiences(client, params);

    let subject: string;
    let sid: string | undefined;
    let allowedScopes: string[];
    // Nivel de autenticación del token de origen (RFC 9470): solo se hereda de tokens propios; de un
    // emisor externo no se sabe cómo autenticó, así que el token derivado sale sin acr/amr/auth_time.
    let assurance: { acr?: string; amr?: readonly string[]; authTime?: number } = {};
    const own = await this.verifyOwn(subjectToken, client);
    if (own !== undefined) {
      if (own.tenantPublicId !== tenant.publicId) this.invalid("SUBJECT_TENANT_MISMATCH");
      // Un token por atestación de app es de un cliente, no de un usuario: no se delega.
      if (isAppAttestationToken(own)) this.invalid("SUBJECT_APP_ATTESTATION");
      subject = own.token.sub;
      sid = own.sid;
      assurance = inheritedAssurance(own);
      allowedScopes = parseScopes(own.scope.join(" ")).filter((s) => client.scopes.includes(s));
    } else {
      const external = await this.trusted.verify(subjectToken, client);
      if (!external.audiences.some((a) => external.issuer.allowedAudiences.includes(a))) {
        this.invalid("SUBJECT_AUD");
      }
      subject = (await this.trusted.resolveUser(external, client)).publicId;
      allowedScopes = [...client.scopes];
    }

    const requested = params.get("scope");
    const scopes = requested === undefined ? allowedScopes : parseScopes(requested);
    if (scopes.length === 0 || !isSubset(scopes, allowedScopes)) {
      throw new OAuthError("invalid_scope", { reason: "SCOPE_WIDENED" });
    }

    let actor = client.clientId;
    const actorToken = params.get("actor_token");
    if (actorToken !== undefined) {
      const actorClaims = await this.verifyOwn(actorToken, client);
      if (actorClaims === undefined) return this.invalid("ACTOR_TOKEN_INVALID");
      if (actorClaims.tenantPublicId !== tenant.publicId) this.invalid("ACTOR_TENANT_MISMATCH");
      if (isAppAttestationToken(actorClaims)) this.invalid("ACTOR_APP_ATTESTATION");
      actor = actorClaims.token.sub;
    }

    // Igual que los grants con sesión: con `openid` el issuer va en `aud` para que sirva en /userinfo.
    const aud =
      scopes.includes("openid") && !audience.includes(this.config.issuer)
        ? [...audience, this.config.issuer]
        : audience;
    const issued = await this.issuer.issueAccessToken({
      client,
      tenant,
      subject,
      audience: aud,
      scope: scopes.join(" "),
      ...(sid === undefined ? {} : { sid }),
      ...assurance,
      act: { sub: actor },
      dpopJkt: ctx.dpopJkt,
    });
    return {
      accessToken: issued.token,
      tokenType: ctx.dpopJkt === undefined ? "Bearer" : "DPoP",
      expiresIn: issued.expiresIn,
      scope: scopes.join(" "),
      issuedTokenType: TOKEN_TYPE_ACCESS,
    };
  }
}

/** acr, amr y auth_time del token propio de origen, para que el token derivado no pierda el MFA. */
/** Token emitido por el grant de atestación de app (lleva `att`). */
function isAppAttestationToken(c: AccessClaims): boolean {
  return c.token.claims.att !== undefined;
}

function inheritedAssurance(own: AccessClaims): {
  acr?: string;
  amr?: readonly string[];
  authTime?: number;
} {
  const raw = own.token.claims.amr;
  const amr = Array.isArray(raw) ? raw.filter((m): m is string => typeof m === "string") : [];
  return {
    ...(own.acr === undefined ? {} : { acr: own.acr }),
    ...(amr.length === 0 ? {} : { amr }),
    ...(own.authTime === undefined ? {} : { authTime: own.authTime }),
  };
}
