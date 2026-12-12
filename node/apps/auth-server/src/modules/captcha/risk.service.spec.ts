// RiskService: contador de fallos en Redis con TTL de ventana y fallback a la base.
import { FakeClock } from "../../../test/support/harness";
import type { AppConfig } from "../../core/config";
import type { KeyRingService } from "../../core/crypto/key-ring.service";
import type { PrismaService } from "../../core/prisma/prisma.service";
import type { RedisService } from "../../core/redis/redis.service";
import { RiskService } from "./risk.service";
import { readSiteConfig } from "./site-config";

const config = readSiteConfig({});

interface Rows {
  failures: { siteId: string; ipHash: string; kind: string }[];
}

function build(redis: { client: unknown }): { risk: RiskService; rows: Rows } {
  const rows: Rows = { failures: [] };
  const prisma = {
    captchaFailure: {
      count: () => Promise.resolve(rows.failures.length),
      create: ({ data }: { data: Rows["failures"][number] }) => {
        rows.failures.push(data);
        return Promise.resolve(data);
      },
    },
  } as unknown as PrismaService;
  const keys = {
    ring: { activeVersion: () => 1, derive: () => Buffer.alloc(32, 1) },
  } as unknown as KeyRingService;
  const appConfig = { captcha: { failureWindowSeconds: 600 } } as unknown as AppConfig;
  const risk = new RiskService(
    appConfig,
    prisma,
    keys,
    new FakeClock(Date.UTC(2026, 0, 1)),
    redis as unknown as RedisService,
  );
  return { risk, rows };
}

/** Redis mínimo: GET y MULTI(INCR, EXPIRE NX). */
function fakeRedis(opts: { fail?: boolean } = {}): {
  service: { client: unknown };
  counters: Map<string, number>;
  expires: { key: string; ttl: number; mode: string }[];
} {
  const counters = new Map<string, number>();
  const expires: { key: string; ttl: number; mode: string }[] = [];
  const client = {
    get: (k: string) =>
      opts.fail === true
        ? Promise.reject(new Error("redis caído"))
        : Promise.resolve(counters.has(k) ? String(counters.get(k)) : null),
    multi: () => {
      let key = "";
      const chain = {
        incr: (k: string) => {
          key = k;
          return chain;
        },
        expire: (k: string, ttl: number, mode: string) => {
          expires.push({ key: k, ttl, mode });
          return chain;
        },
        exec: () => {
          if (opts.fail === true) return Promise.reject(new Error("redis caído"));
          counters.set(key, (counters.get(key) ?? 0) + 1);
          return Promise.resolve([
            [null, counters.get(key)],
            [null, 1],
          ]);
        },
      };
      return chain;
    },
  };
  return { service: { client }, counters, expires };
}

describe("RiskService: contador de fallos", () => {
  it("con Redis: cuenta en Redis con TTL de la ventana y NO toca la base", async () => {
    const redis = fakeRedis();
    const { risk, rows } = build(redis.service);
    await risk.recordFailure("s1", "203.0.113.7", "pow");
    await risk.recordFailure("s1", "203.0.113.7", "pow");
    expect(rows.failures).toHaveLength(0);
    expect(redis.expires.map((e) => [e.ttl, e.mode])).toEqual([
      [600, "NX"],
      [600, "NX"],
    ]);
    const score = await risk.score("s1", config, "203.0.113.7", undefined);
    expect(score).toBe(Math.min(100, 2 * config.scoring.perFailure));
  });

  it("sin Redis configurado: usa la base", async () => {
    const { risk, rows } = build({ client: undefined });
    await risk.recordFailure("s1", "203.0.113.7", "pow");
    expect(rows.failures).toHaveLength(1);
    expect(await risk.score("s1", config, "203.0.113.7", undefined)).toBe(
      Math.min(100, config.scoring.perFailure),
    );
  });

  it("Redis caído: degrada a la base al escribir y al leer", async () => {
    const { risk, rows } = build(fakeRedis({ fail: true }).service);
    await risk.recordFailure("s1", "203.0.113.7", "pow");
    expect(rows.failures).toHaveLength(1);
    expect(await risk.score("s1", config, "203.0.113.7", undefined)).toBe(
      Math.min(100, config.scoring.perFailure),
    );
  });

  it("sin IP no se registra ni se cuenta nada", async () => {
    const redis = fakeRedis();
    const { risk, rows } = build(redis.service);
    await risk.recordFailure("s1", undefined, "pow");
    expect(rows.failures).toHaveLength(0);
    expect(redis.counters.size).toBe(0);
  });
});
