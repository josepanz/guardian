import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { testConfig } from "../../../test/support/test-env";
import type { RedisService } from "../../core/redis/redis.service";
import { CredentialEventsService, type CredentialEventView } from "./credential-events.service";
import { VerificationCache, type CachedIdentity } from "./verification-cache";

/** Bus pub/sub compartido entre "réplicas" (cada una con su cliente y su suscriptor). */
function fakeRedisBus(): () => RedisService {
  const subscribers: ((channel: string, text: string) => void)[] = [];
  return () => {
    let onMessage: ((channel: string, text: string) => void) | undefined;
    const sub = {
      on: (event: string, fn: (channel: string, text: string) => void) => {
        if (event === "message") onMessage = fn;
      },
      subscribe: () => {
        if (onMessage !== undefined) subscribers.push(onMessage);
        return Promise.resolve(1);
      },
      disconnect: () => undefined,
    };
    const client = {
      duplicate: () => sub,
      publish: (channel: string, text: string) => {
        for (const s of subscribers) s(channel, text);
        return Promise.resolve(subscribers.length);
      },
    };
    return { client } as unknown as RedisService;
  };
}

describe("feed de revocaciones: persistencia, push local y entre réplicas", () => {
  const config = testConfig();

  it("publica con seq creciente, filtra por tenant en el polling y purga lo vencido", async () => {
    const prisma = new FakePrisma();
    const events = new CredentialEventsService(config, prisma.asPrisma(), {
      client: undefined,
    } as unknown as RedisService);
    const a1 = await events.publish({
      tenantId: "ta",
      type: "credential.revoked",
      clientId: "c1",
      kid: "k1",
      reason: "x",
    });
    const b1 = await events.publish({ tenantId: "tb", type: "client.suspended", clientId: "c2" });
    const a2 = await events.publish({ tenantId: "ta", type: "secret.rotated", clientId: "c1" });
    expect(a1.seq).toBeLessThan(b1.seq);
    expect(b1.seq).toBeLessThan(a2.seq);
    expect((await events.since("ta", 0)).map((e) => e.seq)).toEqual([a1.seq, a2.seq]);
    expect((await events.since("ta", a1.seq)).map((e) => e.seq)).toEqual([a2.seq]);
    expect(await events.latestSeq("ta")).toBe(a2.seq);
    expect(await events.latestSeq("nadie")).toBe(0);
    expect(await events.purge(new Date(Date.now() + 86_400_000))).toBe(3);
    expect(await events.since("ta", 0)).toEqual([]);
  });

  it("notifica a los suscriptores del proceso y la baja deja de notificar; un suscriptor que falla no corta al resto", async () => {
    const events = new CredentialEventsService(config, new FakePrisma().asPrisma(), {
      client: undefined,
    } as unknown as RedisService);
    const seen: CredentialEventView[] = [];
    events.subscribe(() => {
      throw new Error("suscriptor roto");
    });
    const off = events.subscribe((e) => seen.push(e));
    await events.publish({ tenantId: "t", type: "client.revoked", clientId: "c" });
    off();
    await events.publish({ tenantId: "t", type: "client.revoked", clientId: "c" });
    expect(seen).toHaveLength(1);
  });

  it("con Redis, un evento de una réplica invalida la caché de verificación de la otra", async () => {
    const bus = fakeRedisBus();
    const prisma = new FakePrisma().asPrisma();
    const clock = new FakeClock();
    const podA = new CredentialEventsService(config, prisma, bus());
    const podB = new CredentialEventsService(config, prisma, bus());
    await podA.onModuleInit();
    await podB.onModuleInit();
    const cacheB = new VerificationCache(config, clock, podB);
    cacheB.onModuleInit();
    const identity = {
      apiClient: { clientId: "c1" },
      profile: null,
      tenantPublicId: "t",
      kid: undefined,
      validUntil: null,
    } as unknown as CachedIdentity;
    cacheB.set("basic:abc", identity);
    expect(cacheB.get("basic:abc")).toBeDefined();
    await podA.publish({ tenantId: "t", type: "client.suspended", clientId: "c1" });
    expect(cacheB.get("basic:abc")).toBeUndefined();
    // Un evento de otro cliente no toca lo cacheado.
    cacheB.set("basic:def", identity);
    await podA.publish({ tenantId: "t", type: "client.suspended", clientId: "otro" });
    expect(cacheB.get("basic:def")).toBeDefined();
  });

  it("la réplica que publica no procesa dos veces su propio evento", async () => {
    const bus = fakeRedisBus();
    const pod = new CredentialEventsService(config, new FakePrisma().asPrisma(), bus());
    await pod.onModuleInit();
    let n = 0;
    pod.subscribe(() => (n += 1));
    await pod.publish({ tenantId: "t", type: "client.revoked", clientId: "c" });
    expect(n).toBe(1);
  });
});

describe("VerificationCache", () => {
  it("vence a los CACHE_SECONDS (máx. 60) sin servir stale", () => {
    const clock = new FakeClock();
    const events = new CredentialEventsService(testConfig(), new FakePrisma().asPrisma(), {
      client: undefined,
    } as unknown as RedisService);
    const cache = new VerificationCache(testConfig({ CLIENT_CACHE_SECONDS: "30" }), clock, events);
    const identity = { apiClient: { clientId: "c1" } } as unknown as CachedIdentity;
    cache.set("k", identity);
    clock.advanceSeconds(29);
    expect(cache.get("k")).toBeDefined();
    clock.advanceSeconds(1);
    expect(cache.get("k")).toBeUndefined();
  });

  it("la clave no contiene el valor presentado", () => {
    const key = VerificationCache.keyOf("basic", "Basic c2VjcmV0byBzZWNyZXRv");
    expect(key).not.toContain("c2VjcmV0");
    expect(key.startsWith("basic:")).toBe(true);
  });
});
