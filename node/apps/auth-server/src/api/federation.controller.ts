// Inicio y callback de la federación OIDC (`/v1/federation/start`, `/v1/federation/callback`). Capa
// `api`. Ambos son navegaciones top-level del navegador en el origen del issuer; no llevan Origin ni
// token CSRF. La protección es doble: el `state` de un solo uso y el binding al navegador (login CSRF,
// RFC 6749 §10.12): `start` fija la cookie `__Secure-gd_fed_<id>` y el callback la exige. Sin la
// cookie del navegador que inició el flujo, el callback falla en genérico y no fija la cookie SSO.
// `start` solo crea una transacción para una interacción pendiente cuyo id opaco es la credencial.
// Siempre responde 302 a login-ui o a `resume`; si el login se completó, fija la cookie SSO.
// Parámetros inesperados o repetidos se ignoran.
// Apple (`response_mode=form_post`) llama por POST application/x-www-form-urlencoded desde otro
// sitio: por eso la cookie de binding es `SameSite=None`. Se responde 303 para que el navegador siga
// con GET.
import { Body, Controller, Get, HttpCode, Param, Post, Query, Req, Res } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { AppleNotificationsService } from "../modules/federation/apple-notifications.service";
import { FederationService } from "../modules/federation/federation.service";
import { STRICT } from "./strict-throttle";

const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

@Public()
@Controller("v1/federation")
export class FederationController {
  constructor(
    private readonly federation: FederationService,
    private readonly appleNotifications: AppleNotificationsService,
  ) {}

  /**
   * Notificaciones server-to-server de Apple (consentimiento revocado, cuenta borrada, relay de
   * correo): `{"payload":"<JWS>"}`. Pública (la autenticidad la da la firma). 200 con firma válida
   * aunque el `sub` no exista; 400 si no es válida; 404 si la fuente no es Apple. URL a cargar en
   * Apple Developer: `<issuer>/v1/federation/apple/notifications/<id de la fuente>`.
   */
  @Post("apple/notifications/:source")
  @HttpCode(200)
  @Throttle(STRICT)
  async appleNotification(
    @Param("source") source: string,
    @Body() body: unknown,
  ): Promise<Record<string, never>> {
    await this.appleNotifications.handle(source, body);
    return {};
  }

  /** Crea la transacción, fija la cookie de binding y redirige (302) al IdP. 404 si no corresponde. */
  @Get("start")
  async start(
    @Query() query: Record<string, unknown>,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    const { redirectUrl, setCookie } = await this.federation.start(
      str(query.interaction_id) ?? "",
      str(query.source) ?? "",
      req.headers.cookie,
    );
    res.setHeader("Cache-Control", "no-store");
    res.append("Set-Cookie", setCookie);
    res.redirect(302, redirectUrl);
  }

  @Get("callback")
  callback(
    @Query() query: Record<string, unknown>,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    return this.finish(query, req, res, 302);
  }

  /** Callback `form_post` de Apple: `code`, `state`, `id_token` (se ignora: se canjea el código) y `user`. */
  @Post("callback")
  callbackPost(
    @Body() body: Record<string, unknown> | undefined,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    return this.finish(body ?? {}, req, res, 303);
  }

  private async finish(
    input: Record<string, unknown>,
    req: Request,
    res: Response,
    status: 302 | 303,
  ): Promise<void> {
    const code = str(input.code);
    const state = str(input.state);
    const error = str(input.error);
    const user = status === 303 ? str(input.user) : undefined; // `user` solo existe en el form_post
    const outcome = await this.federation.complete(
      {
        ...(code === undefined ? {} : { code }),
        ...(state === undefined ? {} : { state }),
        ...(error === undefined ? {} : { error }),
        ...(user === undefined ? {} : { user }),
      },
      req.headers.cookie,
    );
    if (outcome.clearCookie !== undefined) res.append("Set-Cookie", outcome.clearCookie);
    if (outcome.ok && outcome.login.sso !== undefined) {
      res.append("Set-Cookie", outcome.login.sso.setCookie);
    }
    res.setHeader("Cache-Control", "no-store");
    res.redirect(status, outcome.redirectUrl);
  }
}
