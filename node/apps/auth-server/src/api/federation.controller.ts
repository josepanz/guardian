// Callback de la federación OIDC (`/v1/federation/callback`). Capa `api`. Es una navegación del
// navegador desde el IdP: no lleva Origin ni CSRF (la protección es el `state` de un solo uso,
// ligado a la interacción). Siempre responde 302 a login-ui o a `resume`; si el login se completó,
// fija la cookie SSO. Parámetros inesperados o repetidos se ignoran.
import { Controller, Get, Query, Res } from "@nestjs/common";
import type { Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { FederationService } from "../modules/federation/federation.service";

const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

@Public()
@Controller("v1/federation")
export class FederationController {
  constructor(private readonly federation: FederationService) {}

  @Get("callback")
  async callback(@Query() query: Record<string, unknown>, @Res() res: Response): Promise<void> {
    const code = str(query.code);
    const state = str(query.state);
    const error = str(query.error);
    const outcome = await this.federation.complete({
      ...(code === undefined ? {} : { code }),
      ...(state === undefined ? {} : { state }),
      ...(error === undefined ? {} : { error }),
    });
    if (outcome.ok && outcome.login.sso !== undefined) {
      res.append("Set-Cookie", outcome.login.sso.setCookie);
    }
    res.redirect(302, outcome.redirectUrl);
  }
}
