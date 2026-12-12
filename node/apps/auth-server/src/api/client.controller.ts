// Identidad del API Client autenticado. Sirve a un cliente (BFF, backoffice, integrador) para
// comprobar con qué modo y scopes lo ve guardian, y a los tests e2e de cada modo.
import { Controller, Get } from "@nestjs/common";
import { CurrentClient, type ClientPrincipal } from "../common/auth/client-principal";
import { ClientAuth } from "../common/decorators/client-auth.decorator";

@Controller("v1/client")
@ClientAuth()
export class ClientController {
  @Get("whoami")
  whoami(@CurrentClient() client: ClientPrincipal): Record<string, unknown> {
    return {
      clientId: client.clientId,
      tenantId: client.tenantPublicId,
      mode: client.mode,
      scopes: client.scopes,
      profile: client.profile ?? null,
    };
  }
}
