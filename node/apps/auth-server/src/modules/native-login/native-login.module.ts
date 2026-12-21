// Módulo del login nativo (oleada 20b): fachada JSON sobre las interacciones de OAuth. Importa
// `OAuthModule` (interacciones, MFA, federación, emisor de códigos) y `CaptchaModule` (exigencia
// por tenant); no duplica ninguna regla.
import { Module } from "@nestjs/common";
import { CaptchaModule } from "../captcha/captcha.module";
import { OAuthModule } from "../oauth/oauth.module";
import { MfaModule } from "../mfa/mfa.module";
import { NativeFederationService } from "./native-federation.service";
import { NativeLoginService } from "./native-login.service";

@Module({
  imports: [OAuthModule, CaptchaModule, MfaModule],
  providers: [NativeLoginService, NativeFederationService],
  exports: [NativeLoginService, NativeFederationService],
})
export class NativeLoginModule {}
