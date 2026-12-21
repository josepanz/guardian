// Atestación de app del login nativo (oleada 20c). Importa `OAuthModule` (HMAC de desafíos y anti-replay)
// y `OutboundModule` (salida a Google con allowlist); no toca el resto del login.
import { Module } from "@nestjs/common";
import { OAuthModule } from "../oauth/oauth.module";
import { OutboundModule } from "../outbound/outbound.module";
import { AppAttestationService, AppleRoots } from "./app-attestation.service";
import { PlayIntegrityService } from "./play-integrity.service";

@Module({
  imports: [OAuthModule, OutboundModule],
  providers: [AppAttestationService, PlayIntegrityService, AppleRoots],
  exports: [AppAttestationService, AppleRoots, PlayIntegrityService],
})
export class AttestationModule {}
