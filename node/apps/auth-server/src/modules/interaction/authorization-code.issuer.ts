// Emisión del código de autorización. Patrón: servicio de salida del flujo interactivo — el
// código es opaco (256 bits CSPRNG), de un solo uso y vida corta; en la base solo su HMAC. Se
// entrega únicamente por redirección al `redirect_uri` registrado, junto con `state` e `iss`.
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { DeviceAuthorizationService } from "../device/device-authorization.service";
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
    private readonly devices: DeviceAuthorizationService,
  ) {}

  /**
   * Completa la interacción y devuelve la URL de redirección con el código. Exige la cookie de binding
   * del navegador que inició la interacción (`cookieHeader`) ANTES de reclamarla.
   */
  async resume(interactionId: string, cookieHeader: string | undefined): Promise<string> {
    await this.interactions.assertBrowser(interactionId, cookieHeader);
    const i = await this.interactions.claim(interactionId);
    if (i.params.deviceId !== undefined && i.params.deviceId !== null) {
      // Autorización de dispositivo (RFC 8628): no hay código ni redirect al cliente; se aprueba y se
      // vuelve a la pantalla `device` de login-ui, que le dice a la persona que ya puede volver al aparato.
      await this.devices.approve(i.params.deviceId, i.sessionId, i.client, i.tenant);
      return this.validator.redirectTo(i.params.redirectUri, null, { result: "approved" });
    }
    const code = await this.createCode(i);
    return this.validator.redirectTo(i.params.redirectUri, i.params.state, { code });
  }

  /**
   * Completa la interacción de un login NATIVO y devuelve el código (la app lo canjea en `/token`
   * con su `code_verifier`) en lugar de redirigir: mismo `claim` atómico, mismo código ligado a PKCE.
   */
  async issueNative(
    interactionId: string,
  ): Promise<{ readonly code: string; readonly state: string | null; readonly iss: string }> {
    const i = await this.interactions.claim(interactionId, true);
    return { code: await this.createCode(i), state: i.params.state, iss: this.config.issuer };
  }

  private async createCode(i: Awaited<ReturnType<InteractionService["claim"]>>): Promise<string> {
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
    return code;
  }
}
