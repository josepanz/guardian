// Módulo base del API Client unificado: política de acceso, rate limit, `lastUsedAt` y feed de
// revocaciones con su caché. Es la capa más baja (sin dependencias de OAuth) para que tanto el
// token endpoint (`OAuthModule`) como el guard de clientes (`ApiClientsModule`) la compartan sin ciclos.
import { Module } from "@nestjs/common";
import { ClientAccessService } from "./client-access.service";
import { ClientRateLimiter } from "./client-rate-limiter.service";
import { CredentialEventsService } from "./credential-events.service";
import { LastUsedService } from "./last-used.service";
import { VerificationCache } from "./verification-cache";

@Module({
  providers: [
    ClientRateLimiter,
    ClientAccessService,
    LastUsedService,
    CredentialEventsService,
    VerificationCache,
  ],
  exports: [
    ClientRateLimiter,
    ClientAccessService,
    LastUsedService,
    CredentialEventsService,
    VerificationCache,
  ],
})
export class ClientPolicyModule {}
