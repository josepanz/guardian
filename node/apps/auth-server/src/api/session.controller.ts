// Sesión BFF: entrega el token CSRF de la sesión actual. Capa `api`. La cookie de acceso
// (`__Host-gdn_at`) es HttpOnly, así que el SPA no puede leerla ni derivar el `sid`; pide acá el
// token CSRF (ligado a ese `sid`) y lo guarda solo en memoria para el header `X-CSRF-Token`.
import { Controller, Get, Inject, Req } from "@nestjs/common";
import type { Request } from "express";
import { verifyJwtWithJwks } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../core/config";
import { SessionService } from "../modules/session/session.service";
import { SigningKeysService } from "../modules/signing-keys/signing-keys.service";
import { OAuthError } from "../common/oauth/oauth-error";
import { Public } from "../common/decorators/public.decorator";
import { CsrfService } from "../modules/session/csrf.service";
import { SessionCookiesService } from "../modules/session/session-cookies.service";
import { AccessTokenVerifierService } from "../modules/tokens/access-token-verifier.service";

@Public()
@Controller("v1/session")
export class SessionController {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly cookies: SessionCookiesService,
    private readonly verifier: AccessTokenVerifierService,
    private readonly csrf: CsrfService,
    private readonly signing: SigningKeysService,
    private readonly sessions: SessionService,
  ) {}

  /**
   * Un access token VENCIDO con firma válida y sesión viva también identifica la sesión: sin esto
   * el SPA no podría pedir el CSRF que necesita para renovar justamente un token vencido (el
   * refresh por cookie exige CSRF). El CSRF solo vale para esa sesión y el refresh se valida aparte.
   */
  private async sidOfExpired(access: string): Promise<string | undefined> {
    try {
      const { keys } = await this.signing.getJwks();
      const { payload } = verifyJwtWithJwks(access, keys, {
        algorithms: ["ES256", "RS256", "EdDSA"],
        typ: "at+jwt",
      });
      const sid = typeof payload.sid === "string" ? payload.sid : undefined;
      if (payload.iss !== this.config.issuer || sid === undefined) return undefined;
      return (await this.sessions.findActive(sid)) === null ? undefined : sid;
    } catch {
      return undefined;
    }
  }

  @Get("csrf")
  async csrfToken(@Req() req: Request): Promise<{ csrfToken: string }> {
    const header = req.headers.cookie;
    const access = this.cookies.read(typeof header === "string" ? header : undefined).access;
    if (access === undefined)
      throw new OAuthError("invalid_token", { reason: "NO_SESSION_COOKIE" });
    let sid: string | undefined;
    try {
      sid = (await this.verifier.verifyAnyAudience(access)).sid;
    } catch (e) {
      if (!(e instanceof OAuthError)) throw e;
      sid = await this.sidOfExpired(access);
      if (sid === undefined) throw e;
    }
    if (sid === undefined) throw new OAuthError("invalid_token", { reason: "NO_SID" });
    return { csrfToken: this.csrf.issue(sid) };
  }
}
