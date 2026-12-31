// Límite propio del grant de atestación de app (desafío y canje), por IP y por cliente, sobre el mismo
// almacén que el rate limit global (Redis compartido entre pods, o memoria). Se cuenta primero la IP:
// una IP ya frenada no consume el cupo del cliente, que es compartido por todas las instalaciones.
import { Inject, Injectable } from "@nestjs/common";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { GuardianThrottlerStorage } from "../../core/redis/redis-throttler.storage";

const WINDOW_MS = 60_000;

export type AttestationStep = "challenge" | "token";

@Injectable()
export class AppAttestationRateLimiter {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly storage: GuardianThrottlerStorage,
  ) {}

  private async count(name: string, key: string, limit: number): Promise<void> {
    const r = await this.storage.increment(`${name}:${key}`, WINDOW_MS, limit, WINDOW_MS, name);
    if (r.isBlocked) throw new RateLimitedException(r.timeToBlockExpire || r.timeToExpire);
  }

  ip(step: AttestationStep, ip: string | undefined): Promise<void> {
    const { ipRateLimit } = this.config.attestation;
    return this.count(`attest-${step}-ip`, ip ?? "unknown", ipRateLimit);
  }

  client(step: AttestationStep, clientRowId: string): Promise<void> {
    const { clientRateLimit } = this.config.attestation;
    return this.count(`attest-${step}-client`, clientRowId, clientRateLimit);
  }
}
