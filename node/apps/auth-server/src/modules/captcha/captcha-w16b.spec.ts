// Unitarios de 16b: IP canónica y prefijos, secciones nuevas de la config, dimensiones de métricas
// (proveedor y nivel), límite por sitio (Redis y memoria) y User-Agent guardable.
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { FakeClock } from "../../../test/support/harness";
import { boundedDims } from "./captcha-metrics.service";
import { normalizeIp, normalizeIpPrefix, storableUserAgent, userAgentNeedle } from "./client-ip";
import { DEFAULT_CONFIG, readSiteConfig, validateSiteConfigInput } from "./site-config";
import { SiteRateLimiter } from "./site-rate-limiter.service";

const seal = (_id: string, a: string): string => a;

describe("IP canónica", () => {
  it.each([
    ["203.0.113.7", "203.0.113.7"],
    ["::ffff:203.0.113.7", "203.0.113.7"],
    ["2001:db8::1", "2001:db8:0:0:0:0:0:1"],
    ["2001:DB8:0:0:0:0:0:0001", "2001:db8:0:0:0:0:0:1"],
    ["::1", "0:0:0:0:0:0:0:1"],
    ["fe80::1%eth0", "fe80:0:0:0:0:0:0:1"],
    ["::ffff:0:1", "0.0.0.1"],
  ])("%s -> %s", (raw, want) => {
    expect(normalizeIp(raw)).toBe(want);
  });

  it.each(["", "999.1.1.1", "1.2.3", "abc", "2001:db8:::1", "1:2:3:4:5:6:7:8:9", "x".repeat(80)])(
    "rechaza %j",
    (raw) => {
      expect(normalizeIp(raw)).toBeUndefined();
    },
  );
});

describe("prefijos de IP", () => {
  it.each([
    ["192.168.", "192.168."],
    ["10.", "10."],
    ["10.1.2.", "10.1.2."],
    ["10.1.2.3", "10.1.2.3"],
    ["2001:db8:", "2001:db8:"],
    ["2001:0DB8:", "2001:db8:"],
    ["fe80:0:0:0:0:0:0:1", "fe80:0:0:0:0:0:0:1"],
  ])("%s -> %s", (raw, want) => {
    expect(normalizeIpPrefix(raw)).toBe(want);
  });

  it.each([
    "",
    "10",
    "10.1.2.3.",
    "10..",
    "300.",
    "2001:db8::",
    "2001:db8",
    "::",
    "1:2:3:4:5:6:7:8:",
    "10.%",
    "a.b.",
    ".*",
  ])("rechaza %j (sin regex ni comodines)", (raw) => {
    expect(normalizeIpPrefix(raw)).toBeUndefined();
  });
});

describe("User-Agent guardable", () => {
  it("quita controles, recorta y trunca a 512; el texto de búsqueda a 100", () => {
    expect(storableUserAgent("a\r\nb\u0000c")).toBe("abc");
    expect(storableUserAgent("x".repeat(900))).toHaveLength(512);
    expect(storableUserAgent("  ")).toBeUndefined();
    expect(storableUserAgent(undefined)).toBeUndefined();
    expect(userAgentNeedle("y".repeat(500))).toHaveLength(100);
    expect(userAgentNeedle("\n")).toBeUndefined();
  });
});

describe("config 16b: gateway, rateLimit y events", () => {
  it("defaults: sin límite propio; IP y User-Agent se guardan", () => {
    const c = readSiteConfig({});
    expect(c.rateLimit).toEqual({});
    expect(c.events).toEqual({ storeClientIp: true, storeUserAgent: true });
    const gw = readSiteConfig({ gateway: { provider: "turnstile", siteKey: "k", failover: true } });
    expect(gw.gateway).toMatchObject({ minScore: 0.5, clientFailoverExtraBits: 2 });
    // lo guardado inválido vuelve al default; solo un `false` explícito apaga
    const bad = readSiteConfig({
      events: { storeClientIp: "true", retentionDays: -3 },
      rateLimit: { issuePerMinute: 0, redeemPerMinute: 9 },
      gateway: { provider: "turnstile", siteKey: "k", failover: true, minScore: 7 },
    });
    expect(bad.events).toEqual({ storeClientIp: true, storeUserAgent: true });
    expect(readSiteConfig({ events: { storeClientIp: false } }).events).toEqual({
      storeClientIp: false,
      storeUserAgent: true,
    });
    expect(bad.rateLimit).toEqual({ redeemPerMinute: 9 });
    expect(bad.gateway?.minScore).toBe(0.5);
  });

  it("acepta las secciones, las reemplaza completas y las deja en el doc a persistir", () => {
    const r = validateSiteConfigInput(
      {
        rateLimit: { issuePerMinute: 10, siteverifyPerMinute: 100 },
        events: { storeClientIp: true, retentionDays: 14 },
        gateway: {
          provider: "recaptcha",
          siteKey: "k",
          failover: true,
          minScore: 0.8,
          clientFailoverExtraBits: 0,
        },
      },
      seal,
    );
    if (!r.ok) throw new Error(r.problems.join(","));
    expect(r.config.rateLimit).toEqual({ issuePerMinute: 10, siteverifyPerMinute: 100 });
    expect(r.config.events).toEqual({
      storeClientIp: true,
      storeUserAgent: true,
      retentionDays: 14,
    });
    expect(r.config.gateway).toMatchObject({ minScore: 0.8, clientFailoverExtraBits: 0 });
    const next = validateSiteConfigInput({ rateLimit: {} }, seal, r.config);
    if (!next.ok) throw new Error("válida");
    expect(next.config.rateLimit).toEqual({});
    expect(next.config.events.storeClientIp).toBe(true); // lo no enviado se conserva
  });

  it.each([
    [{ rateLimit: { issuePerMinute: 0 } }, "rateLimit.issuePerMinute"],
    [{ rateLimit: { redeemPerMinute: 100_001 } }, "rateLimit.redeemPerMinute"],
    [{ rateLimit: { x: 1 } }, "rateLimit.x"],
    [{ rateLimit: 3 }, "rateLimit.invalid"],
    [{ events: { storeClientIp: 1 } }, "events.storeClientIp"],
    [{ events: { storeUserAgent: "no" } }, "events.storeUserAgent"],
    [{ events: { retentionDays: 0 } }, "events.retentionDays"],
    [{ events: { retentionDays: 366 } }, "events.retentionDays"],
    [{ events: { otra: true } }, "events.otra"],
    [{ events: [] }, "events.invalid"],
    [
      { gateway: { provider: "turnstile", siteKey: "k", failover: true, minScore: 1.1 } },
      "gateway.minScore",
    ],
    [
      {
        gateway: {
          provider: "turnstile",
          siteKey: "k",
          failover: true,
          clientFailoverExtraBits: 9,
        },
      },
      "gateway.clientFailoverExtraBits",
    ],
    [{ gateway: { provider: "x", siteKey: "k", failover: true } }, "gateway.invalid"],
  ])("rechaza %j con %s", (cfg, problem) => {
    const r = validateSiteConfigInput(cfg, seal);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.problems).toContain(problem);
  });

  it("DEFAULT_CONFIG guarda IP y User-Agent", () => {
    expect(DEFAULT_CONFIG.events.storeClientIp).toBe(true);
    expect(DEFAULT_CONFIG.events.storeUserAgent).toBe(true);
  });
});

describe("dimensiones de métricas: proveedor y nivel", () => {
  const site = { allowedHosts: ["app.example.org"] };
  const raw = { browser: "chrome", os: "linux", action: "default", host: "app.example.org" };
  const gw = { provider: "hcaptcha", siteKey: "k", failover: true } as const;
  const cfg = {
    enforcedActions: [],
    gateway: { ...gw, minScore: 0.5, clientFailoverExtraBits: 2 },
  };

  it("el motor local es `local` y el nivel es el tipo; el gateway lleva el proveedor", () => {
    expect(boundedDims(site, cfg, { ...raw, kind: "pow" })).toMatchObject({
      provider: "local",
      level: "pow",
    });
    expect(boundedDims(site, cfg, { ...raw, kind: "gateway" })).toMatchObject({
      provider: "hcaptcha",
      level: "gateway",
    });
    expect(boundedDims(site, cfg, { ...raw, kind: "bypass" })).toMatchObject({
      provider: "local",
      level: "bypass",
    });
  });

  it("failover pisa el nivel; lo desconocido o sin dato cae en other (cardinalidad acotada)", () => {
    expect(boundedDims(site, cfg, { ...raw, kind: "pow", failover: true })).toMatchObject({
      provider: "local",
      level: "failover",
    });
    expect(boundedDims(site, cfg, { ...raw, kind: "inventado" }).level).toBe("other");
    expect(boundedDims(site, cfg, raw)).toMatchObject({ provider: "other", level: "other" });
    // gateway sin sección de gateway: sin proveedor conocido
    expect(boundedDims(site, { enforcedActions: [] }, { ...raw, kind: "gateway" }).provider).toBe(
      "other",
    );
  });
});

describe("límite por sitio (memoria por pod)", () => {
  const make = (): { limiter: SiteRateLimiter; clock: FakeClock } => {
    const clock = new FakeClock();
    const limiter = new SiteRateLimiter({ client: undefined } as never, clock);
    return { limiter, clock };
  };

  it("sin límite configurado no cuenta ni lanza", async () => {
    const { limiter } = make();
    for (let i = 0; i < 50; i++) await limiter.check("s", "issue", undefined, "ip");
  });

  it("supera el tope: 429 con Retry-After hasta el fin de la ventana; otra IP y ruta no se ven", async () => {
    const { limiter } = make();
    await limiter.check("s", "issue", 2, "ipA");
    await limiter.check("s", "issue", 2, "ipA");
    const err = await limiter.check("s", "issue", 2, "ipA").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RateLimitedException);
    expect((err as RateLimitedException).retryAfterSeconds).toBeGreaterThan(0);
    expect((err as RateLimitedException).retryAfterSeconds).toBeLessThanOrEqual(60);
    await limiter.check("s", "issue", 2, "ipB");
    await limiter.check("s", "redeem", 2, "ipA");
    await limiter.check("otro", "issue", 2, "ipA");
  });

  it("la ventana siguiente arranca de cero", async () => {
    const { limiter, clock } = make();
    await limiter.check("s", "issue", 1, "ip");
    await expect(limiter.check("s", "issue", 1, "ip")).rejects.toBeInstanceOf(RateLimitedException);
    clock.advanceSeconds(61);
    await limiter.check("s", "issue", 1, "ip");
  });

  it("con Redis cuenta ahí; si Redis falla, cae a memoria sin fallar", async () => {
    const hits = new Map<string, number>();
    const redis = {
      client: {
        multi: () => ({
          incr: (key: string) => ({
            pexpire: () => ({
              exec: () => {
                hits.set(key, (hits.get(key) ?? 0) + 1);
                return Promise.resolve([
                  [null, hits.get(key)],
                  [null, 1],
                ]);
              },
            }),
          }),
        }),
      },
    };
    const clock = new FakeClock();
    const limiter = new SiteRateLimiter(redis as never, clock);
    await limiter.check("s", "issue", 1, "ip");
    await expect(limiter.check("s", "issue", 1, "ip")).rejects.toBeInstanceOf(RateLimitedException);
    expect([...hits.keys()].every((k) => k.startsWith("gdn:captcha:rl:s:issue:"))).toBe(true);
    const broken = new SiteRateLimiter(
      {
        client: {
          multi: () => {
            throw new Error("down");
          },
        },
      } as never,
      clock,
    );
    await broken.check("s", "issue", 1, "ip");
    await expect(broken.check("s", "issue", 1, "ip")).rejects.toBeInstanceOf(RateLimitedException);
  });
});
