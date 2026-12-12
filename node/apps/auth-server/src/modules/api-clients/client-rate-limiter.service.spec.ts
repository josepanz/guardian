import { FakeClock } from "../../../test/support/harness";
import type { RedisService } from "../../core/redis/redis.service";
import { ClientRateLimiter } from "./client-rate-limiter.service";

const client = { id: "c1", rateLimitPerMinute: 2, burst: 1 };

/** Redis mínimo: INCR + PEXPIRE dentro de MULTI. */
function fakeRedis(fail = false): { service: RedisService; keys: string[] } {
  const counters = new Map<string, number>();
  const keys: string[] = [];
  const client = {
    multi: () => {
      let key = "";
      const chain = {
        incr: (k: string) => {
          key = k;
          return chain;
        },
        pexpire: () => chain,
        exec: () => {
          if (fail) return Promise.reject(new Error("conexión rechazada"));
          counters.set(key, (counters.get(key) ?? 0) + 1);
          keys.push(key);
          return Promise.resolve([
            [null, counters.get(key)],
            [null, 1],
          ]);
        },
      };
      return chain;
    },
  };
  return { service: { client } as unknown as RedisService, keys };
}

describe("ClientRateLimiter", () => {
  it("memoria por pod: permite rateLimit + burst por ventana y devuelve Retry-After", async () => {
    const clock = new FakeClock(Date.UTC(2026, 0, 1, 12, 0, 20));
    const limiter = new ClientRateLimiter({ client: undefined } as unknown as RedisService, clock);
    const results = [];
    for (let i = 0; i < 4; i++) results.push(await limiter.check(client));
    expect(results.map((r) => r.allowed)).toEqual([true, true, true, false]);
    expect(results[3]?.retryAfterSeconds).toBe(40);
    clock.advanceSeconds(40);
    expect((await limiter.check(client)).allowed).toBe(true);
  });

  it("los clientes tienen contadores independientes", async () => {
    const limiter = new ClientRateLimiter(
      { client: undefined } as unknown as RedisService,
      new FakeClock(),
    );
    for (let i = 0; i < 3; i++) await limiter.check(client);
    expect((await limiter.check(client)).allowed).toBe(false);
    expect((await limiter.check({ ...client, id: "c2" })).allowed).toBe(true);
  });

  it("con Redis el contador es compartido y la clave lleva el id del cliente, nunca una IP", async () => {
    const redis = fakeRedis();
    const clock = new FakeClock();
    const a = new ClientRateLimiter(redis.service, clock);
    const b = new ClientRateLimiter(redis.service, clock); // otra réplica, mismo Redis
    expect((await a.check(client)).allowed).toBe(true);
    expect((await b.check(client)).allowed).toBe(true);
    expect((await a.check(client)).allowed).toBe(true);
    expect((await b.check(client)).allowed).toBe(false);
    expect(redis.keys.every((k) => k.startsWith("gdn:crl:c1:"))).toBe(true);
  });

  it("si Redis falla cae a memoria por pod (con warning) y no rechaza por el error", async () => {
    const limiter = new ClientRateLimiter(fakeRedis(true).service, new FakeClock());
    expect((await limiter.check(client)).allowed).toBe(true);
    expect((await limiter.check(client)).allowed).toBe(true);
    expect((await limiter.check(client)).allowed).toBe(true);
    expect((await limiter.check(client)).allowed).toBe(false);
  });
});
