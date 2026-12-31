import { RateLimitedException } from "../../common/http/problem.exceptions";
import type { AppConfig } from "../../core/config";
import { GuardianThrottlerStorage } from "../../core/redis/redis-throttler.storage";
import type { RedisService } from "../../core/redis/redis.service";
import { AppAttestationRateLimiter } from "./app-attestation-rate-limiter";

function limiter(attestation: Partial<AppConfig["attestation"]>): AppAttestationRateLimiter {
  const config = {
    attestation: { ipRateLimit: 1000, clientRateLimit: 0, clientFailureLimit: 2, ...attestation },
  } as unknown as AppConfig;
  const storage = new GuardianThrottlerStorage({ client: undefined } as unknown as RedisService);
  return new AppAttestationRateLimiter(config, storage);
}

describe("AppAttestationRateLimiter", () => {
  it("bajo el cupo de fallos no frena a nadie, ni a la IP que falló", async () => {
    const l = limiter({});
    await l.failure("c1", "198.51.100.1");
    await expect(l.guard("c1", "198.51.100.1")).resolves.toBeUndefined();
  });

  it("agotado el cupo: frena solo a las IPs con fallos (y a la desconocida), no a las limpias", async () => {
    const l = limiter({});
    await l.failure("c1", "198.51.100.1");
    await l.failure("c1", "198.51.100.2");
    for (const ip of ["198.51.100.1", "198.51.100.2", undefined]) {
      const err = await l.guard("c1", ip).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(RateLimitedException);
      expect((err as RateLimitedException).retryAfterSeconds).toBeGreaterThan(0);
    }
    await expect(l.guard("c1", "203.0.113.7")).resolves.toBeUndefined();
    // otro cliente no se entera
    await expect(l.guard("c2", "198.51.100.1")).resolves.toBeUndefined();
  });

  it("el tope duro por cliente está apagado con 0 y cuenta todo con > 0", async () => {
    const off = limiter({ clientRateLimit: 0 });
    for (let i = 0; i < 5; i++) await off.client("token", "c1");
    const on = limiter({ clientRateLimit: 1 });
    await on.client("token", "c1");
    await expect(on.client("token", "c1")).rejects.toBeInstanceOf(RateLimitedException);
  });
});
