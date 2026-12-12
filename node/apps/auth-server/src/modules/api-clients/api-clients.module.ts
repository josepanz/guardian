// Autenticación y ciclo de vida de credenciales de API Clients (oleada 7): autenticador de los 4
// modos, secretos `gcs1_`, credenciales GAK-1/GAK-1A, verificación GRS-1 de entrada y firmador de
// webhooks salientes. Depende de OAuth (verificación de access tokens) y de la política base.
import { Module } from "@nestjs/common";
import { PrismaApiKeyRegistry } from "../clients/api-key.registry";
import { OAuthModule } from "../oauth/oauth.module";
import { OutboundModule } from "../outbound/outbound.module";
import { ApiCredentialService } from "./api-credential.service";
import { ClientAuthenticator } from "./client-authenticator.service";
import { ClientPolicyModule } from "./client-policy.module";
import { ClientSecretService } from "./client-secret.service";
import { nonceStoreProvider, NONCE_STORE } from "./nonce-store.provider";
import { SignedCredentialService } from "./signed-credential.service";
import { WebhookSignerService } from "./webhook-signer.service";

@Module({
  imports: [OAuthModule, OutboundModule, ClientPolicyModule],
  providers: [
    PrismaApiKeyRegistry,
    nonceStoreProvider,
    ClientSecretService,
    ApiCredentialService,
    SignedCredentialService,
    ClientAuthenticator,
    WebhookSignerService,
  ],
  exports: [
    NONCE_STORE,
    ClientSecretService,
    ApiCredentialService,
    ClientAuthenticator,
    WebhookSignerService,
    ClientPolicyModule,
  ],
})
export class ApiClientsModule {}
