// Emisión del código de autorización. Patrón: servicio de salida del flujo interactivo — el
// código es opaco (256 bits CSPRNG), de un solo uso y vida corta; en la base solo su HMAC. Se
// entrega únicamente por redirección al `redirect_uri` registrado, junto con `state` e `iss`.
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { AuthorizeRequestService } from "./authorize-request.service";
import { InteractionService } from "./interaction.service";

@Injectable()
export class AuthorizationCodeIssuer {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly interactions: InteractionService,
    private readonly validator: AuthorizeRequestService,
  ) {}

  /** Completa la interacción y devuelve la URL de redirección con el código. */
  async resume(interactionId: string): Promise<string> {
    const i = await this.interactions.claim(interactionId);
    const code = this.opaque.generate();
    const { hash, version } = this.opaque.hashForStorage("code", code);
    await this.prisma.authorizationCode.create({
      data: {
        tenantId: i.tenant.id,
        clientId: i.client.id,
        sessionId: i.sessionId,
        codeHash: hash,
        masterKeyVersion: version,
        redirectUri: i.params.redirectUri,
        scope: i.params.scope,
        audience: i.params.audience,
        dpopJkt: i.params.dpopJkt,
        codeChallenge: i.params.codeChallenge,
        codeChallengeMethod: "S256",
        nonce: i.params.nonce,
        expiresAt: new Date(
          this.clock.nowDate().getTime() + this.config.oauth.authCodeTtlSeconds * 1000,
        ),
      },
    });
    return this.validator.redirectTo(i.params.redirectUri, i.params.state, { code });
  }
}
