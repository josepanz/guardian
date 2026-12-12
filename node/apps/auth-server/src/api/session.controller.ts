// Sesión BFF: entrega el token CSRF de la sesión actual. Capa `api`. La cookie de acceso
// (`__Host-gdn_at`) es HttpOnly, así que el SPA no puede leerla ni derivar el `sid`; pide acá el
// token CSRF (ligado a ese `sid`) y lo guarda solo en memoria para el header `X-CSRF-Token`.
import { Controller, Get, Req } from "@nestjs/common";
import type { Request } from "express";
import { OAuthError } from "../common/oauth/oauth-error";
import { Public } from "../common/decorators/public.decorator";
import { CsrfService } from "../modules/session/csrf.service";
import { SessionCookiesService } from "../modules/session/session-cookies.service";
import { AccessTokenVerifierService } from "../modules/tokens/access-token-verifier.service";

@Public()
@Controller("v1/session")
export class SessionController {
  constructor(
    private readonly cookies: SessionCookiesService,
    private readonly verifier: AccessTokenVerifierService,
    private readonly csrf: CsrfService,
  ) {}

  @Get("csrf")
  async csrfToken(@Req() req: Request): Promise<{ csrfToken: string }> {
    const header = req.headers.cookie;
    const access = this.cookies.read(typeof header === "string" ? header : undefined).access;
    if (access === undefined)
      throw new OAuthError("invalid_token", { reason: "NO_SESSION_COOKIE" });
    const claims = await this.verifier.verifyAnyAudience(access);
    if (claims.sid === undefined) throw new OAuthError("invalid_token", { reason: "NO_SID" });
    return { csrfToken: this.csrf.issue(claims.sid) };
  }
}
