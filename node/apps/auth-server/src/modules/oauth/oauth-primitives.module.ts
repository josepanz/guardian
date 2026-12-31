// Piezas de OAuth sin dependencias de otros módulos (HMAC de tokens opacos y anti-replay). Viven en un
// módulo propio para que `AttestationModule` las use sin importar `OAuthModule`, que a su vez lo importa
// (grant de atestación de app): así no hay ciclo.
import { Module } from "@nestjs/common";
import { JtiService } from "./jti.service";
import { OpaqueTokenService } from "./opaque-token.service";

@Module({
  providers: [OpaqueTokenService, JtiService],
  exports: [OpaqueTokenService, JtiService],
})
export class OAuthPrimitivesModule {}
