// Registro de API keys GAK-1 sobre Prisma. Patrón: adapter del `ApiKeyRegistry` del core — la
// validación en capas vive en el core; acá solo se resuelve el `kid` contra la base.
// Convención de derivación: tenant = Tenant.publicId, client = ApiClient.clientId.
import { Injectable } from "@nestjs/common";
import type { ApiKeyRecord, ApiKeyRegistry } from "@josepanz/guardian-core";
import { PrismaService } from "../../core/prisma/prisma.service";

const toEpoch = (d: Date | null): number | null =>
  d === null ? null : Math.floor(d.getTime() / 1000);

@Injectable()
export class PrismaApiKeyRegistry implements ApiKeyRegistry {
  constructor(private readonly prisma: PrismaService) {}

  async find(kid: string): Promise<ApiKeyRecord | undefined> {
    const cred = await this.prisma.apiCredential.findFirst({
      where: { kid, kind: "api_key_derived" },
    });
    if (!cred?.kid || !cred.env || cred.masterKeyVersion === null) {
      return undefined;
    }
    const apiClient = await this.prisma.apiClient.findFirst({
      where: { id: cred.apiClientId, deletedAt: null },
    });
    if (apiClient === null) return undefined;
    const tenant = await this.prisma.tenant.findFirst({ where: { id: apiClient.tenantId } });
    if (tenant === null) return undefined;
    return {
      kid: cred.kid,
      env: cred.env,
      version: cred.masterKeyVersion,
      tenant: tenant.publicId,
      client: apiClient.clientId,
      generation: cred.generation,
      status: cred.status,
      expiresAt: toEpoch(cred.expiresAt),
      graceUntil: toEpoch(cred.graceUntil),
    };
  }
}
