// Endpoints OAuth 2.1 (`/oauth2/*`). Capa `api`: solo traduce HTTP; la lógica vive en modules/.
// Todas son @Public (la autenticación es la del protocolo: cliente, PKCE, token) — el test
// anti-BFLA exige la declaración explícita.
import { Controller, Get, HttpCode, Post, Query, Req, Res, Body } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import type { Request, Response } from "express";
import { OAuthError } from "../common/oauth/oauth-error";
import { Public } from "../common/decorators/public.decorator";
import { DeviceAuthorizationService } from "../modules/device/device-authorization.service";
import { GRANT } from "../modules/grants/grant";
import { ClientAuthService } from "../modules/clients/client-auth.service";
import { TokenEndpointService } from "../modules/grants/token-endpoint.service";
import { TokenResponseService } from "../modules/grants/token-response.service";
import { AuthorizationCodeIssuer } from "../modules/interaction/authorization-code.issuer";
import { AuthorizeService } from "../modules/interaction/authorize.service";
import { clearInteractionCookie } from "../modules/interaction/interaction-binding";
import { ParService } from "../modules/interaction/par.service";
import { IntrospectionService } from "../modules/oauth/introspection.service";
import { LogoutService } from "../modules/oauth/logout.service";
import { OAuthParams } from "../modules/oauth/params";
import { RevocationService } from "../modules/oauth/revocation.service";
import { STRICT } from "./strict-throttle";
import { SessionCookiesService } from "../modules/session/session-cookies.service";
import { TenantService } from "../modules/tenants/tenant.service";

/** Cabecera de valor único; si llegó repetida se trata como ausente (nunca se elige una). */
function one(v: string | string[] | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}

@Public()
@Controller("oauth2")
export class OAuthController {
  constructor(
    private readonly authorizeService: AuthorizeService,
    private readonly codeIssuer: AuthorizationCodeIssuer,
    private readonly tokenEndpoint: TokenEndpointService,
    private readonly tokenResponse: TokenResponseService,
    private readonly clients: ClientAuthService,
    private readonly tenants: TenantService,
    private readonly introspection: IntrospectionService,
    private readonly revocation: RevocationService,
    private readonly par: ParService,
    private readonly logoutService: LogoutService,
    private readonly cookies: SessionCookiesService,
    private readonly devices: DeviceAuthorizationService,
  ) {}

  @Get("authorize")
  async authorize(
    @Req() req: Request,
    @Query() query: unknown,
    @Res() res: Response,
  ): Promise<void> {
    const { url, setCookie } = await this.authorizeService.authorize(
      query,
      one(req.headers.cookie),
    );
    if (setCookie !== undefined) res.append("Set-Cookie", setCookie);
    res.redirect(302, url);
  }

  /** Último paso del login de navegador: exige la cookie de binding y la borra al completar. */
  @Get("authorize/resume")
  async resume(@Req() req: Request, @Query() query: unknown, @Res() res: Response): Promise<void> {
    const id = OAuthParams.from(query).require("interaction_id");
    const url = await this.codeIssuer.resume(id, one(req.headers.cookie));
    res.append("Set-Cookie", clearInteractionCookie(id));
    res.redirect(302, url);
  }

  @Post("token")
  @HttpCode(200)
  async token(@Req() req: Request, @Body() body: unknown, @Res() res: Response): Promise<void> {
    const outcome = await this.tokenEndpoint.execute({
      body,
      authorization: one(req.headers.authorization),
      apiKey: one(req.headers["x-api-key"]),
      dpopHeader: req.headers.dpop,
      cookieHeader: one(req.headers.cookie),
      csrfToken: one(req.headers["x-csrf-token"]),
      origin: one(req.headers.origin),
      secFetchSite: one(req.headers["sec-fetch-site"]),
      ip: req.ip,
    });
    this.tokenResponse.write(req, res, outcome.client, outcome.result);
  }

  /**
   * Device authorization grant (RFC 8628 §3.1): el dispositivo pide su par de códigos. El cliente se
   * autentica como en el token endpoint y debe tener habilitado el grant (por cliente, en `grantTypes`).
   */
  @Post("device_authorization")
  @HttpCode(200)
  @Throttle(STRICT)
  async deviceAuthorization(
    @Req() req: Request,
    @Body() body: unknown,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    const params = OAuthParams.from(body);
    const { client, tenant } = await this.confidentialCaller(req, params);
    if (!client.grantTypes.includes(GRANT.deviceCode)) {
      throw new OAuthError("unauthorized_client", { reason: "GRANT_NOT_ENABLED" });
    }
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    return this.devices.start(client, tenant, params);
  }

  /** Introspección y revocación exigen autenticación del cliente. */
  private async confidentialCaller(req: Request, params: OAuthParams) {
    const { client, method } = await this.clients.authenticate({
      authorization: one(req.headers.authorization),
      apiKey: one(req.headers["x-api-key"]),
      params,
      ip: req.ip,
    });
    const tenant = await this.tenants.findActiveById(client.tenantId);
    if (tenant === null) throw new OAuthError("invalid_client", { reason: "TENANT_INACTIVE" });
    return { client, method, tenant };
  }

  @Post("introspect")
  @HttpCode(200)
  async introspect(@Req() req: Request, @Body() body: unknown): Promise<unknown> {
    const params = OAuthParams.from(body);
    const { method, tenant } = await this.confidentialCaller(req, params);
    if (method === "none") throw new OAuthError("invalid_client", { reason: "PUBLIC_INTROSPECT" });
    return this.introspection.introspect(tenant, params.require("token"));
  }

  @Post("revoke")
  @HttpCode(200)
  async revoke(@Req() req: Request, @Body() body: unknown): Promise<Record<string, never>> {
    const params = OAuthParams.from(body);
    const { client } = await this.confidentialCaller(req, params);
    await this.revocation.revoke(client, params.require("token"));
    return {};
  }

  @Post("par")
  @HttpCode(201)
  async pushAuthorization(@Req() req: Request, @Body() body: unknown): Promise<unknown> {
    const params = OAuthParams.from(body);
    const { client } = await this.confidentialCaller(req, params);
    const pushed = await this.par.push(client, params);
    return { request_uri: pushed.requestUri, expires_in: pushed.expiresIn };
  }

  @Get("logout")
  async rpLogout(@Query() query: unknown, @Res() res: Response): Promise<void> {
    res.redirect(302, await this.logoutService.rpInitiated(OAuthParams.from(query)));
  }

  @Post("logout")
  @HttpCode(204)
  async bffLogout(@Req() req: Request, @Res({ passthrough: true }) res: Response): Promise<void> {
    await this.logoutService.bff(
      one(req.headers.cookie),
      {
        csrfToken: one(req.headers["x-csrf-token"]),
        origin: one(req.headers.origin),
        secFetchSite: one(req.headers["sec-fetch-site"]),
      },
      () => {
        this.cookies.clear(res);
      },
    );
  }
}
