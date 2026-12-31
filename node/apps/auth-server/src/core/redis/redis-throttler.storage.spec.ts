import { GuardianThrottlerStorage } from "./redis-throttler.storage";
import type { RedisService } from "./redis.service";

/** Redis mínimo en memoria: INCR, GET, PTTL, PEXPIRE, SET PX y MULTI. */
function fakeRedis(): { service: RedisService; keys: () => string[] } {
  const data = new Map<string, { v: number; exp: number }>();
  const now = (): number => Date.now();
  const live = (k: string): { v: number; exp: number } | undefined => {
    const e = data.get(k);
    if (e !== undefined && e.exp !== 0 && e.exp <= now()) {
      data.delete(k);
      return undefined;
    }
    return e;
  };
  const client = {
    multi: () => {
      const ops: (() => unknown)[] = [];
      const chain = {
        incr: (k: string) => {
          ops.push(() => {
            const e = live(k) ?? { v: 0, exp: 0 };
            e.v += 1;
            data.set(k, e);
            return e.v;
          });
          return chain;
        },
        get: (k: string) => {
          ops.push(() => {
            const e = live(k);
            return e === undefined ? null : String(e.v);
          });
          return chain;
        },
        pttl: (k: string) => {
          ops.push(() => {
            const e = live(k);
            return e === undefined ? -2 : e.exp === 0 ? -1 : e.exp - now();
          });
          return chain;
        },
        exec: () => Promise.resolve(ops.map((op) => [null, op()])),
      };
      return chain;
    },
    pexpire: (k: string, ms: number) => {
      const e = live(k);
      if (e !== undefined) e.exp = now() + ms;
      return Promise.resolve(1);
    },
    set: (k: string, _v: string, _px: string, ms: number) => {
      data.set(k, { v: 1, exp: now() + ms });
      return Promise.resolve("OK");
    },
  };
  return { service: { client } as unknown as RedisService, keys: () => [...data.keys()] };
}

describe("GuardianThrottlerStorage", () => {
  it("sin Redis usa memoria por pod y cuenta los hits", async () => {
    const storage = new GuardianThrottlerStorage({ client: undefined } as unknown as RedisService);
    const a = await storage.increment("ip-1", 60_000, 2, 0, "default");
    const b = await storage.increment("ip-1", 60_000, 2, 0, "default");
    const c = await storage.increment("ip-1", 60_000, 2, 0, "default");
    expect([a.totalHits, b.totalHits, c.totalHits]).toEqual([1, 2, 3]);
    expect(c.isBlocked).toBe(true);
  });

  it("con Redis cuenta compartido, bloquea al pasar el límite y no guarda la IP en claro", async () => {
    const { service, keys } = fakeRedis();
    const storage = new GuardianThrottlerStorage(service);
    const r1 = await storage.increment("203.0.113.9", 60_000, 2, 0, "default");
    const r2 = await storage.increment("203.0.113.9", 60_000, 2, 0, "default");
    const r3 = await storage.increment("203.0.113.9", 60_000, 2, 0, "default");
    expect([r1.isBlocked, r2.isBlocked, r3.isBlocked]).toEqual([false, false, true]);
    expect(r1.timeToExpire).toBeGreaterThan(0);
    expect(keys().join(",")).not.toContain("203.0.113.9");
  });

  it("aplica la duración de bloqueo cuando se configura", async () => {
    const { service } = fakeRedis();
    const storage = new GuardianThrottlerStorage(service);
    await storage.increment("k", 60_000, 1, 30_000, "default");
    const over = await storage.increment("k", 60_000, 1, 30_000, "default");
    expect(over.isBlocked).toBe(true);
    expect(over.timeToBlockExpire).toBe(30);
    const still = await storage.increment("k", 60_000, 1, 30_000, "default");
    expect(still.isBlocked).toBe(true);
  });

  it("peek lee los hits sin sumar, con y sin Redis", async () => {
    for (const service of [fakeRedis().service, { client: undefined } as unknown as RedisService]) {
      const storage = new GuardianThrottlerStorage(service);
      expect(await storage.peek("k", "fail")).toEqual({ totalHits: 0, timeToExpire: 0 });
      await storage.increment("k", 60_000, 10, 0, "fail");
      await storage.increment("k", 60_000, 10, 0, "fail");
      const seen = await storage.peek("k", "fail");
      expect(seen.totalHits).toBe(2);
      expect(seen.timeToExpire).toBeGreaterThan(0);
      expect((await storage.peek("k", "fail")).totalHits).toBe(2);
    }
  });
});
