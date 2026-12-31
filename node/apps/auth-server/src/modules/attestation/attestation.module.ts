// Atestación de app (login nativo y grant `app-attestation`). Importa las primitivas de OAuth (HMAC y
// anti-replay)
// y `OutboundModule` (salida a Google con allowlist); no toca el resto del login.
import { Module } from "@nestjs/common";
import { OAuthPrimitivesModule } from "../oauth/oauth-primitives.module";
import { OutboundModule } from "../outbound/outbound.module";
import { AppAttestationService, AppleRoots } from "./app-attestation.service";
import { PlayIntegrityService } from "./play-integrity.service";

@Module({
  imports: [OAuthPrimitivesModule, OutboundModule],
  providers: [AppAttestationService, PlayIntegrityService, AppleRoots],
  exports: [AppAttestationService, AppleRoots, PlayIntegrityService],
})
export class AttestationModule {}
