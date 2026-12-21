// Fachada de `/oauth2/authorize`. Patrón: facade sobre validador, PAR e interacciones. Devuelve
// SIEMPRE una URL de redirección: a login-ui con un `interaction_id` opaco (flujo normal) o al
// `redirect_uri` ya validado con el error (RFC 6749 §4.1.2.1). Los errores de cliente o de
// `redirect_uri` salen como excepción (400) y nunca redirigen.
import { Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { OAuthParams } from "../oauth/params";
import {
  AuthorizeRedirectError,
  AuthorizeRequestService,
  type AuthorizeParams,
} from "./authorize-request.service";
import { InteractionService, type BeginResult } from "./interaction.service";
import { ParService } from "./par.service";

@Injectable()
export class AuthorizeService {
  constructor(
    private readonly validator: AuthorizeRequestService,
    private readonly par: ParService,
    private readonly interactions: InteractionService,
  ) {}

  /** URL de destino y, si se creó una interacción de navegador, la cookie de binding a fijar. */
  async authorize(rawQuery: unknown, cookieHeader?: string): Promise<BeginResult> {
    const params = OAuthParams.from(rawQuery);
    const client = await this.validator.loadClient(params.get("client_id"));
    try {
      const requestUri = params.get("request_uri");
      const validated: AuthorizeParams =
        requestUri === undefined
          ? this.validator.validate(client, params)
          : await this.par.consume(client, requestUri);
      return await this.interactions.begin(client, validated, cookieHeader);
    } catch (e) {
      if (e instanceof AuthorizeRedirectError) {
        return { url: this.validator.redirectTo(e.redirectUri, e.state, { error: e.code }) };
      }
      if (e instanceof OAuthError) throw e;
      throw e;
    }
  }
}
