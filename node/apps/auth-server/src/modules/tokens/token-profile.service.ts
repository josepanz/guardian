// Perfil criptográfico de firma de tokens (spec/PQ-PROFILES §2). Patrón: resolución por capas
// (cliente > tenant > `classic`) sobre datos ya cargados, más una consulta por ids públicos para el
// verificador. Fallo cerrado: un valor desconocido en la base no degrada a `classic`.
//  - Los clientes de sesión BFF quedan en `classic`: un access token PQ (~6 KB) no entra en la
//    cookie `__Host-gdn_at` (límite de 4 KB por cookie).
//  - `hybrid` firma ES256 con la clave clásica: exige `SIGNING_ALG=ES256`.
import { Injectable } from "@nestjs/common";
import type { Client, Tenant } from "@prisma/client";
import { isPqProfile, type PqProfile } from "@josepanz/guardian-core";
import { PrismaService } from "../../core/prisma/prisma.service";

type TenantProfile = Pick<Tenant, "tokenProfile">;
type ClientProfile = Pick<Client, "tokenProfile" | "cookieSession">;

function checked(value: string): PqProfile {
  if (!isPqProfile(value)) throw new Error("UNKNOWN_PROFILE");
  return value;
}

/** Perfil efectivo de un cliente: el suyo, o el del tenant; `classic` para sesiones BFF. */
export function effectiveProfile(client: ClientProfile, tenant: TenantProfile): PqProfile {
  if (client.cookieSession) return "classic";
  return checked(client.tokenProfile ?? tenant.tokenProfile);
}

@Injectable()
export class TokenProfileService {
  constructor(private readonly prisma: PrismaService) {}

  forClient(client: ClientProfile, tenant: TenantProfile): PqProfile {
    return effectiveProfile(client, tenant);
  }

  /** Para el id_token, que solo trae el cliente: busca el tenant. */
  async forClientRow(client: Client): Promise<PqProfile> {
    const tenant = await this.prisma.tenant.findFirst({ where: { id: client.tenantId } });
    if (tenant === null) throw new Error("UNKNOWN_TENANT");
    return effectiveProfile(client, tenant);
  }

  /**
   * Perfil con el que verificar un token ya emitido, a partir de su `client_id` (leído SIN verificar
   * solo para elegir la política; la firma decide después). El tenant es el del cliente, no el que
   * declare el token. Cliente desconocido: `undefined` (token rechazado; no se asume `classic`).
   */
  async forClientId(clientId: string): Promise<PqProfile | undefined> {
    const client = await this.prisma.client.findFirst({ where: { clientId } });
    if (client === null) return undefined;
    return this.forClientRow(client);
  }
}
