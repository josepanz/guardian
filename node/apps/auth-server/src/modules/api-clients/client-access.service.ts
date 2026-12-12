// Política de acceso de un API Client ya autenticado. Patrón: chain of responsibility de chequeos
// baratos — estado, vencimiento, modo permitido (acotado por el perfil), perfil exigido, IP real y
// rate limit — que corre igual para los cuatro modos y para el token endpoint OAuth.
//   401 genérico: cliente inactivo, revocado, vencido o tenant inactivo (no revela cuál);
//   403: modo no habilitado, perfil distinto, IP fuera de la allowlist o que el perfil exige;
//   429: rate limit con `Retry-After`.
// La IP es la de `req.ip`, resuelta por Express con los proxies de confianza explícitos
// (TRUSTED_PROXIES); un `X-Forwarded-For` de un origen no confiable se ignora.
import { ForbiddenException, Injectable, UnauthorizedException } from "@nestjs/common";
import type { ApiClient, ClientProfile } from "@prisma/client";
import type { ClientAuthMode } from "../../common/auth/client-principal";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { ClientRateLimiter } from "./client-rate-limiter.service";
import { effectiveModes } from "./profile.policy";
import { ipAllowed } from "./scopes";

export interface AccessSubject {
  readonly apiClient: ApiClient;
  readonly profile: ClientProfile | null;
}

export interface AccessContext {
  readonly mode: ClientAuthMode;
  readonly ip: string | undefined;
  /** Perfil que exige la ruta (`@ClientAuth({ profile })`). */
  readonly requiredProfile?: string | undefined;
}

@Injectable()
export class ClientAccessService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly limiter: ClientRateLimiter,
  ) {}

  /** Lanza la excepción HTTP que corresponda; si retorna, el acceso está permitido. */
  async assertAccess(subject: AccessSubject, ctx: AccessContext): Promise<void> {
    const { apiClient, profile } = subject;
    const now = this.clock.nowDate().getTime();
    if (
      apiClient.deletedAt !== null ||
      apiClient.status !== "active" ||
      (apiClient.expiresAt !== null && apiClient.expiresAt.getTime() <= now)
    ) {
      throw new UnauthorizedException();
    }
    if (!effectiveModes(apiClient.allowedAuthModes, profile).includes(ctx.mode)) {
      throw new ForbiddenException();
    }
    if (ctx.requiredProfile !== undefined && profile?.name !== ctx.requiredProfile) {
      throw new ForbiddenException();
    }
    const mustHaveIps = profile?.requireIp === true && apiClient.allowedIps.length === 0;
    if (mustHaveIps || !ipAllowed(ctx.ip, apiClient.allowedIps)) throw new ForbiddenException();
    const decision = await this.limiter.check(apiClient);
    if (!decision.allowed) throw new RateLimitedException(decision.retryAfterSeconds);
  }

  /**
   * Token endpoint OAuth: si el cliente OAuth autenticado pertenece a un API Client, aplica la misma
   * política (modo `client_credentials`). Un cliente OAuth sin API Client no se toca. Devuelve el
   * código interno del rechazo, o `undefined` si pasa.
   */
  async checkOauthClient(
    oauthClientId: string,
    ip: string | undefined,
  ): Promise<string | undefined> {
    const apiClient = await this.prisma.apiClient.findFirst({
      where: { oauthClientId, deletedAt: null },
    });
    if (apiClient === null) return undefined;
    const profile =
      apiClient.profileId === null
        ? null
        : await this.prisma.clientProfile.findFirst({ where: { id: apiClient.profileId } });
    try {
      await this.assertAccess({ apiClient, profile }, { mode: "client_credentials", ip });
      return undefined;
    } catch (e) {
      if (e instanceof RateLimitedException) return "APICLIENT_RATE_LIMITED";
      return e instanceof ForbiddenException ? "APICLIENT_FORBIDDEN" : "APICLIENT_INACTIVE";
    }
  }
}
