// Callback de la federación OIDC (`/v1/federation/callback`). Capa `api`. Es una navegación del
// navegador desde el IdP: no lleva Origin ni CSRF (la protección es el `state` de un solo uso,
// ligado a la interacción). Siempre responde 302 a login-ui o a `resume`; si el login se completó,
// fija la cookie SSO. Parámetros inesperados o repetidos se ignoran.
// Apple (`response_mode=form_post`) llama por POST application/x-www-form-urlencoded desde otro
// sitio: la transacción vive en la base (no en una cookie), así que el POST cross-site funciona sin
// `SameSite=None`; la protección anti-CSRF es el `state` HMAC de un solo uso. Se responde 303 para
// que el navegador siga con GET.
import { Body, Controller, Get, Post, Query, Res } from "@nestjs/common";
import type { Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { FederationService } from "../modules/federation/federation.service";

const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

@Public()
@Controller("v1/federation")
export class FederationController {
  constructor(private readonly federation: FederationService) {}

  @Get("callback")
  callback(@Query() query: Record<string, unknown>, @Res() res: Response): Promise<void> {
    return this.finish(query, res, 302);
  }

  /** Callback `form_post` de Apple: `code`, `state`, `id_token` (se ignora: se canjea el código) y `user`. */
  @Post("callback")
  callbackPost(
    @Body() body: Record<string, unknown> | undefined,
    @Res() res: Response,
  ): Promise<void> {
    return this.finish(body ?? {}, res, 303);
  }

  private async finish(
    input: Record<string, unknown>,
    res: Response,
    status: 302 | 303,
  ): Promise<void> {
    const code = str(input.code);
    const state = str(input.state);
    const error = str(input.error);
    const user = status === 303 ? str(input.user) : undefined; // `user` solo existe en el form_post
    const outcome = await this.federation.complete({
      ...(code === undefined ? {} : { code }),
      ...(state === undefined ? {} : { state }),
      ...(error === undefined ? {} : { error }),
      ...(user === undefined ? {} : { user }),
    });
    if (outcome.ok && outcome.login.sso !== undefined) {
      res.append("Set-Cookie", outcome.login.sso.setCookie);
    }
    res.redirect(status, outcome.redirectUrl);
  }
}
