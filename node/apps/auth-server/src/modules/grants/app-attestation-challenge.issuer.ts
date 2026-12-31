// Emisión del desafío: solo para clientes que pueden usar el grant. Cualquier otro caso (inexistente,
// web, sin el grant, atestación apagada, tenant inactivo) recibe la MISMA respuesta: no se enumeran
// clientes. Patrón: application service.
import { Injectable } from "@nestjs/common";
import { NativeLoginError } from "../../common/http/native-login.error";
import { PrismaService } from "../../core/prisma/prisma.service";
import { parseAttestation } from "../attestation/attestation-config";
import { TenantService } from "../tenants/tenant.service";
import {
  APP_ATTESTATION_CHALLENGE_TTL_SECONDS,
  AppAttestationChallengeService,
} from "./app-attestation-challenge.service";
import { AppAttestationRateLimiter } from "./app-attestation-rate-limiter";
import { GRANT } from "./grant";

@Injectable()
export class AppAttestationChallengeIssuer {
  constructor(
    private readonly prisma: PrismaService,
    private readonly tenants: TenantService,
    private readonly challenges: AppAttestationChallengeService,
    private readonly limiter: AppAttestationRateLimiter,
  ) {}

  async issue(
    clientId: string,
    ip: string | undefined,
  ): Promise<{ readonly challenge: string; readonly expires_in: number }> {
    await this.limiter.ip("challenge", ip);
    const client = await this.prisma.client.findFirst({ where: { clientId, deletedAt: null } });
    if (
      client?.status !== "active" ||
      client.applicationType !== "native" ||
      client.type !== "public" ||
      client.tokenEndpointAuthMethod !== "none" ||
      !client.grantTypes.includes(GRANT.appAttestation) ||
      parseAttestation(client.attestation) === undefined ||
      (await this.tenants.findActiveById(client.tenantId)) === null
    ) {
      throw new NativeLoginError("unauthorized_client", 403, "ATTEST_CHALLENGE_DENIED");
    }
    await this.limiter.client("challenge", client.id);
    await this.limiter.guard(client.id, ip);
    return {
      challenge: this.challenges.issue(client.id),
      expires_in: APP_ATTESTATION_CHALLENGE_TTL_SECONDS,
    };
  }
}
