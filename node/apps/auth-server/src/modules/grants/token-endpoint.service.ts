// Esqueleto del endpoint `/oauth2/token`. Patrón: template method + registro de handlers (OCP):
//   1. validar `grant_type` (implicit y password prohibidos: nunca se atienden);
//   2. autenticar al cliente (método registrado, sin degradar);
//   3. el cliente debe tener el grant habilitado (`unauthorized_client` si no);
//   4. DPoP opcional por cliente (exigido si `dpopRequired`);
//   5. delegar en el `GrantHandler` del grant y auditar el resultado.
// Un refresh token por cookie (BFF) se detecta acá y se marca para exigir CSRF/Origin.
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { OAuthError } from "../../common/oauth/oauth-error";
import { AuditService } from "../audit/audit.service";
import { ClientAuthService } from "../clients/client-auth.service";
import { OAuthParams } from "../oauth/params";
import { SessionCookiesService } from "../session/session-cookies.service";
import { DpopService } from "../tokens/dpop.service";
import { TenantService } from "../tenants/tenant.service";
import {
  FORBIDDEN_GRANTS,
  GRANT,
  GRANT_HANDLERS,
  type GrantHandler,
  type TokenResult,
} from "./grant";

/**
 * Solo token-exchange admite `audience` y `resource` repetidos (RFC 8693 §2.1); se mira el
 * `grant_type` crudo (si llegara repetido, el parseo lo rechaza igual). El resto: RFC 6749 §3.1.
 */
function repeatableFor(body: unknown): readonly string[] {
  if (typeof body !== "object" || body === null) return [];
  const grantType = (body as Record<string, unknown>).grant_type;
  return grantType === GRANT.tokenExchange ? ["audience", "resource"] : [];
}

export interface TokenRequest {
  readonly body: unknown;
  readonly authorization: string | undefined;
  readonly apiKey: string | undefined;
  readonly dpopHeader: string | readonly string[] | undefined;
  readonly cookieHeader: string | undefined;
  readonly csrfToken: string | undefined;
  readonly origin: string | undefined;
  readonly secFetchSite: string | undefined;
  /** IP real de la request (`req.ip`). */
  readonly ip?: string | undefined;
}

export interface TokenOutcome {
  readonly client: Client;
  readonly result: TokenResult;
}

@Injectable()
export class TokenEndpointService {
  constructor(
    @Inject(GRANT_HANDLERS) private readonly handlers: readonly GrantHandler[],
    private readonly clients: ClientAuthService,
    private readonly tenants: TenantService,
    private readonly dpop: DpopService,
    private readonly cookies: SessionCookiesService,
    private readonly audit: AuditService,
  ) {}

  async execute(req: TokenRequest): Promise<TokenOutcome> {
    const params = OAuthParams.from(req.body, { repeatable: repeatableFor(req.body) });
    const grantType = params.require("grant_type");
    if (FORBIDDEN_GRANTS.includes(grantType)) {
      throw new OAuthError("unsupported_grant_type", { reason: "GRANT_FORBIDDEN" });
    }
    const handler = this.handlers.find((h) => h.grantType === grantType);
    if (handler === undefined) {
      throw new OAuthError("unsupported_grant_type", { reason: "GRANT_UNKNOWN" });
    }
    const { client, method } = await this.clients.authenticate({
      authorization: req.authorization,
      apiKey: req.apiKey,
      params,
      ip: req.ip,
    });
    if (!client.grantTypes.includes(grantType)) {
      throw new OAuthError("unauthorized_client", { reason: "GRANT_NOT_ENABLED" });
    }
    const tenant = await this.tenants.findActiveById(client.tenantId);
    if (tenant === null) throw new OAuthError("invalid_client", { reason: "TENANT_INACTIVE" });

    const jkt = await this.dpop.validate({
      method: "POST",
      path: "/oauth2/token",
      dpopHeader: req.dpopHeader,
    });
    this.dpop.requireIfConfigured(client.dpopRequired, jkt);

    let cookieRefresh;
    if (grantType === "refresh_token" && client.cookieSession) {
      const cookie = this.cookies.read(req.cookieHeader).refresh;
      if (params.has("refresh_token") || cookie === undefined) {
        throw new OAuthError("invalid_request", { reason: "REFRESH_COOKIE_REQUIRED" });
      }
      cookieRefresh = {
        token: cookie,
        csrf: { csrfToken: req.csrfToken, origin: req.origin, secFetchSite: req.secFetchSite },
      };
    }
    try {
      const result = await handler.handle({
        client,
        tenant,
        method,
        params,
        dpopJkt: jkt,
        ip: req.ip,
        cookieRefresh,
      });
      await this.audit.recordSafe({
        scope: `tenant:${tenant.publicId}`,
        tenantId: tenant.id,
        actor: `client:${client.clientId}`,
        action: "token.issue",
        resource: `grant:${grantType.split(":").pop() ?? grantType}`,
        outcome: "success",
      });
      return { client, result };
    } catch (e) {
      await this.audit.recordSafe({
        scope: `tenant:${tenant.publicId}`,
        tenantId: tenant.id,
        actor: `client:${client.clientId}`,
        action: "token.issue",
        resource: `grant:${grantType.split(":").pop() ?? grantType}`,
        outcome: "failure",
        reason: e instanceof OAuthError ? e.reason.slice(0, 60) : "ERROR",
      });
      throw e;
    }
  }
}
