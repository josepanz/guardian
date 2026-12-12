import { Controller, Get } from "@nestjs/common";
import {
  AcceptCredentials,
  CurrentPrincipal,
  Public,
  RequireAcr,
  RequirePermissions,
  RequireScopes,
  anyOf,
  type Principal,
} from "@josepanz/guardian-nestjs";

@Controller()
export class OrdersController {
  @Get("health")
  @Public()
  health(): { ok: true } {
    return { ok: true };
  }

  /** Un usuario con el permiso `orders:read` en su token. */
  @Get("orders")
  @RequirePermissions("orders:read")
  list(@CurrentPrincipal() who: Principal): { subject: string } {
    return { subject: who.subject };
  }

  /** Un usuario con permiso O un cliente máquina (client_credentials) con el scope. */
  @Get("reports")
  @anyOf({ permissions: ["reports:read"] }, { scopes: ["reports:read"] })
  reports(@CurrentPrincipal() who: Principal): { kind: string } {
    return { kind: who.kind };
  }

  /** API key GAK-1 de un integrador (`x-api-key`), verificada por el auth-server, con el scope. */
  @Get("exports")
  @AcceptCredentials("api_key")
  @RequireScopes("exports:read")
  exportOrders(@CurrentPrincipal() who: Principal): { client: string; kid: string | undefined } {
    return { client: who.subject, kid: who.kid };
  }

  /** Step-up: exige MFA y autenticación de hace menos de 15 min (401 RFC 9470 si no alcanza). */
  @Get("orders/refund")
  @RequireAcr("urn:guardian:acr:2", 900)
  refund(): { ok: true } {
    return { ok: true };
  }
}
