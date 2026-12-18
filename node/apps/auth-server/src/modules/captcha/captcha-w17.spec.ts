// Unitarios de 17: escalada por volumen (config, escalera que no baja, contadores y flujo completo de
// un bot que RESUELVE siempre) y cupo del failover declarado por el navegador.
import type { CaptchaSite } from "@prisma/client";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { FakeClock } from "../../../test/support/harness";
import type { AppConfig } from "../../core/config";
import type { KeyRingService } from "../../core/crypto/key-ring.service";
import type { PrismaService } from "../../core/prisma/prisma.service";
import type { CaptchaEventInput, CaptchaEventsService } from "./captcha-events.service";
import type { CaptchaKeysService } from "./captcha-keys.service";
import type { CaptchaMetricsService } from "./captcha-metrics.service";
import type { CaptchaSiteService } from "./captcha-site.service";
import type { CaptchaStoreService } from "./captcha-store.service";
import { CaptchaService } from "./captcha.service";
import type { KindId, SiteConfig } from "./captcha.types";
import { EscalationService } from "./escalation.service";
import type { GatewayService } from "./gateway/gateway.service";
import { ChallengeKindRegistry } from "./kinds/registry";
import { chooseStep, type RiskService } from "./risk.service";
import { DEFAULT_CONFIG, readSiteConfig, validateSiteConfigInput } from "./site-config";
import type { SiteRateLimiter } from "./site-rate-limiter.service";

const seal = (_id: string, a: string): string => a;
const all = (): boolean => true;

describe("config de escalation", () => {
  it("sin el bloque usa los defaults (blockAt apagado)", () => {
    expect(readSiteConfig({}).escalation).toEqual({
      enabled: true,
      windowSeconds: 600,
      everyAttempts: 10,
      powBitsPerStep: 2,
      requireGatewayAt: 20,
      blockAt: null,
      failoverQuota: 2,
    });
    expect(DEFAULT_CONFIG.escalation.blockAt).toBeNull();
  });

  it("lectura tolerante: lo inválido vuelve al default y null apaga los umbrales", () => {
    const c = readSiteConfig({
      escalation: { windowSeconds: 5, everyAttempts: 1, powBitsPerStep: 9, requireGatewayAt: null },
    });
    expect(c.escalation).toMatchObject({
      windowSeconds: 600,
      everyAttempts: 10,
      powBitsPerStep: 2,
      requireGatewayAt: null,
      blockAt: null,
    });
    // incoherente en la base: se conserva el bloqueo, se pierde el forzado del gateway
    expect(
      readSiteConfig({ escalation: { requireGatewayAt: 30, blockAt: 30 } }).escalation,
    ).toMatchObject({ requireGatewayAt: null, blockAt: 30 });
  });

  it("acepta, conserva lo no enviado y deja el bloque en el doc a persistir", () => {
    const r = validateSiteConfigInput(
      { escalation: { everyAttempts: 5, blockAt: 50, requireGatewayAt: 15 } },
      seal,
    );
    if (!r.ok) throw new Error(r.problems.join(","));
    expect(r.config.escalation).toMatchObject({
      enabled: true,
      everyAttempts: 5,
      blockAt: 50,
      requireGatewayAt: 15,
      failoverQuota: 2,
    });
    const next = validateSiteConfigInput({ escalation: { enabled: false } }, seal, r.config);
    if (!next.ok) throw new Error("válida");
    expect(next.config.escalation).toMatchObject({ enabled: false, everyAttempts: 5 });
    const off = validateSiteConfigInput({ escalation: { blockAt: null } }, seal, r.config);
    if (!off.ok) throw new Error("válida");
    expect(off.config.escalation.blockAt).toBeNull();
  });

  it.each([
    [{ escalation: { enabled: "si" } }, "escalation.enabled"],
    [{ escalation: { windowSeconds: 59 } }, "escalation.windowSeconds"],
    [{ escalation: { windowSeconds: 3601 } }, "escalation.windowSeconds"],
    [{ escalation: { everyAttempts: 1 } }, "escalation.everyAttempts"],
    [{ escalation: { everyAttempts: 1001 } }, "escalation.everyAttempts"],
    [{ escalation: { powBitsPerStep: 9 } }, "escalation.powBitsPerStep"],
    [{ escalation: { failoverQuota: 21 } }, "escalation.failoverQuota"],
    [{ escalation: { requireGatewayAt: 0 } }, "escalation.requireGatewayAt"],
    [{ escalation: { blockAt: 1.5 } }, "escalation.blockAt"],
    [{ escalation: { otra: 1 } }, "escalation.otra"],
    [{ escalation: 3 }, "escalation.invalid"],
    // blockAt debe superar a requireGatewayAt (default 20) mientras éste exista
    [{ escalation: { blockAt: 20 } }, "escalation.blockAt"],
    [{ escalation: { requireGatewayAt: 40, blockAt: 30 } }, "escalation.blockAt"],
  ])("rechaza %j con %s", (cfg, problem) => {
    const r = validateSiteConfigInput(cfg, seal);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.problems).toContain(problem);
  });

  it("blockAt menor es válido si requireGatewayAt se apaga en la misma solicitud", () => {
    const r = validateSiteConfigInput({ escalation: { requireGatewayAt: null, blockAt: 5 } }, seal);
    expect(r.ok).toBe(true);
  });
});

describe("chooseStep: endurece, no baja", () => {
  const gateway = {
    provider: "turnstile",
    siteKey: "k",
    failover: true,
    minScore: 0.5,
    clientFailoverExtraBits: 2,
  } as const;

  it("cada tramo de volumen sube un escalón y el nivel es el mayor entre puntaje y volumen", () => {
    expect(chooseStep(DEFAULT_CONFIG, 0, all, 1)).toMatchObject({ kind: "arithmetic", level: 1 });
    expect(chooseStep(DEFAULT_CONFIG, 0, all, 2)).toMatchObject({ kind: "slider", level: 2 });
    expect(chooseStep(DEFAULT_CONFIG, 100, all, 0)).toMatchObject({ kind: "slider", level: 2 });
    expect(chooseStep(DEFAULT_CONFIG, 40, all, 0)).toMatchObject({ kind: "arithmetic", level: 1 });
    expect(chooseStep(DEFAULT_CONFIG, 40, all, 2)).toMatchObject({ kind: "slider", level: 2 });
  });

  it("pasado el tope marca overflow y endurece", () => {
    expect(chooseStep(DEFAULT_CONFIG, 0, all, 3)).toEqual({
      kind: "slider",
      level: 2,
      overflow: true,
      hardened: true,
    });
  });

  it("si el escalón pedido no está disponible SUBE al siguiente disponible", () => {
    const noArithmetic = (k: KindId): boolean => k !== "arithmetic";
    expect(chooseStep(DEFAULT_CONFIG, 40, noArithmetic)).toMatchObject({
      kind: "slider",
      level: 2,
      hardened: false,
    });
  });

  it("sin ninguno superior queda el más alto disponible, endurecido (nunca uno más barato si hay otro)", () => {
    const onlyPow = (k: KindId): boolean => k === "pow";
    expect(chooseStep(DEFAULT_CONFIG, 100, onlyPow)).toMatchObject({
      kind: "pow",
      level: 0,
      hardened: true,
    });
    const cfg: SiteConfig = {
      ...DEFAULT_CONFIG,
      ladder: [
        { minScore: 0, kind: "pow" },
        { minScore: 30, kind: "arithmetic" },
        { minScore: 60, kind: "gateway" },
      ],
      gateway,
    };
    expect(chooseStep(cfg, 90, (k) => k !== "gateway")).toMatchObject({
      kind: "arithmetic",
      level: 1,
      hardened: true,
    });
  });
});

describe("EscalationService: contadores por sitio e ipH", () => {
  it("ventana fija: suma, cambia de ventana y no mezcla sitios ni IP; sin IP no cuenta", async () => {
    const clock = new FakeClock();
    const svc = new EscalationService({ client: undefined } as never, clock);
    const cfg = { windowSeconds: 60 };
    expect(await svc.hit("vol", "s1", "ipA", cfg)).toBe(1);
    expect(await svc.hit("vol", "s1", "ipA", cfg)).toBe(2);
    expect(await svc.hit("vol", "s1", "ipB", cfg)).toBe(1);
    expect(await svc.hit("vol", "s2", "ipA", cfg)).toBe(1);
    expect(await svc.hit("fo", "s1", "ipA", cfg)).toBe(1);
    expect(await svc.hit("vol", "s1", "", cfg)).toBe(0);
    expect(svc.retryAfterSeconds(cfg)).toBeGreaterThan(0);
    expect(svc.retryAfterSeconds(cfg)).toBeLessThanOrEqual(60);
    clock.advanceSeconds(61);
    expect(await svc.hit("vol", "s1", "ipA", cfg)).toBe(1);
  });

  it("con Redis cuenta ahí con la clave del sitio y el ipH (jamás la IP); si falla, memoria", async () => {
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
    const svc = new EscalationService(redis as never, new FakeClock());
    await svc.hit("vol", "s1", "hmac123", { windowSeconds: 600 });
    expect([...hits.keys()][0]).toContain("gdn:captcha:esc:vol:s1:hmac123:");
    const broken = new EscalationService(
      {
        client: {
          multi: () => {
            throw new Error("down");
          },
        },
      } as never,
      new FakeClock(),
    );
    expect(await broken.hit("vol", "s1", "x", { windowSeconds: 60 })).toBe(1);
    expect(await broken.hit("vol", "s1", "x", { windowSeconds: 60 })).toBe(2);
  });
});

// --------------------------------------------------------------------------- flujo con CaptchaService

const GATEWAY = {
  provider: "turnstile",
  siteKey: "site-key",
  failover: true,
  minScore: 0.5,
  clientFailoverExtraBits: 2,
} as const;

interface Rig {
  service: CaptchaService;
  events: CaptchaEventInput[];
  clock: FakeClock;
}

function rig(configJson: Record<string, unknown>): Rig {
  const site = {
    id: "site1",
    publicId: "pub1",
    status: "active",
    allowedHosts: ["app.example.com"],
    config: configJson,
    masterKeyVersion: 1,
  } as unknown as CaptchaSite;
  const clock = new FakeClock();
  const events: CaptchaEventInput[] = [];
  const keys = {
    activeVersion: () => 1,
    seal: (_s: string, _k: string, payload: unknown) => JSON.stringify(payload),
    open: (_s: string, _k: string, token: string) => ({
      version: 1,
      payload: JSON.parse(token) as Record<string, unknown>,
    }),
    servicesFor: () => ({ answerMac: () => "mac", riddleMac: () => "mac" }),
  } as unknown as CaptchaKeysService;
  const ring = { activeVersion: () => 1, derive: () => Buffer.alloc(32, 1) };
  const service = new CaptchaService(
    {
      captcha: { challengeTtlSeconds: 300, tokenTtlSeconds: 300 },
      issuer: "https://auth.example.com",
    } as unknown as AppConfig,
    {} as unknown as PrismaService,
    clock,
    { ring } as unknown as KeyRingService,
    keys,
    {
      findBySiteKeyAnyStatus: () => Promise.resolve(site),
      gatewaySecretOf: () => "secret",
    } as unknown as CaptchaSiteService,
    { claim: () => Promise.resolve(true) } as unknown as CaptchaStoreService,
    {
      score: () => Promise.resolve(0),
      recordFailure: () => Promise.resolve(),
    } as unknown as RiskService,
    { bump: () => Promise.resolve() } as unknown as CaptchaMetricsService,
    { record: (e: CaptchaEventInput) => events.push(e) } as unknown as CaptchaEventsService,
    new ChallengeKindRegistry(),
    { verify: () => Promise.resolve({ status: "unavailable" }) } as unknown as GatewayService,
    { check: () => Promise.resolve() } as unknown as SiteRateLimiter,
    new EscalationService({ client: undefined } as never, clock),
  );
  return { service, events, clock };
}

const REQ = { siteKey: "pk", host: "app.example.com" };
const IP = "203.0.113.7";

/** Un bot que resuelve siempre: issue + solve (PoW correcta) + redeem; devuelve lo servido. */
async function botRound(
  r: Rig,
): Promise<{ kind: string; level: number; bits?: number; blocked?: number }> {
  let issued;
  try {
    issued = await r.service.issue(REQ, IP);
  } catch (e) {
    if (e instanceof RateLimitedException)
      return { kind: "429", level: -1, blocked: e.retryAfterSeconds };
    throw e;
  }
  return {
    kind: issued.kind,
    level: issued.level,
    ...(typeof issued.params.bits === "number" ? { bits: issued.params.bits } : {}),
  };
}

describe("escalada por volumen: bot que resuelve siempre", () => {
  it("sin gateway: sube por la escalera y termina en el visual tope con PoW endurecida irrelevante", async () => {
    const r = rig({ escalation: { everyAttempts: 3, windowSeconds: 600 } });
    const kinds: string[] = [];
    for (let i = 0; i < 12; i++) kinds.push((await botRound(r)).kind);
    // volumen 1,2 -> pow; 3..5 -> arithmetic; 6..8 -> slider; 9+ -> tope local (slider)
    expect(kinds.slice(0, 2)).toEqual(["pow", "pow"]);
    expect(kinds.slice(2, 5)).toEqual(["arithmetic", "arithmetic", "arithmetic"]);
    expect(kinds.slice(5)).toEqual(Array(7).fill("slider"));
    expect(r.events.some((e) => e.errorCode === "volume-escalated")).toBe(true);
  });

  it("con gateway: pasa el tope o llega a requireGatewayAt y el gateway es obligatorio", async () => {
    const r = rig({ gateway: GATEWAY, escalation: { everyAttempts: 3, requireGatewayAt: 7 } });
    const kinds: string[] = [];
    for (let i = 0; i < 8; i++) kinds.push((await botRound(r)).kind);
    expect(kinds).toEqual([
      "pow",
      "pow",
      "arithmetic",
      "arithmetic",
      "arithmetic",
      "slider",
      "gateway",
      "gateway",
    ]);
    expect(r.events.filter((e) => e.errorCode === "gateway-forced")).toHaveLength(2);
  });

  it("con gateway y sin requireGatewayAt: pasado el último escalón va al gateway", async () => {
    const r = rig({
      gateway: GATEWAY,
      escalation: { everyAttempts: 2, requireGatewayAt: null },
    });
    const kinds: string[] = [];
    for (let i = 0; i < 8; i++) kinds.push((await botRound(r)).kind);
    expect(kinds.slice(0, 2)).toEqual(["pow", "arithmetic"]);
    expect(kinds.slice(-1)).toEqual(["gateway"]);
  });

  it("blockAt: 429 con Retry-After hasta el fin de la ventana y la ventana siguiente arranca de cero", async () => {
    const r = rig({ escalation: { everyAttempts: 100, blockAt: 4, requireGatewayAt: null } });
    const out = [];
    for (let i = 0; i < 5; i++) out.push(await botRound(r));
    expect(out.slice(0, 3).every((o) => o.kind === "pow")).toBe(true);
    expect(out[3]?.kind).toBe("429");
    expect(out[3]?.blocked).toBeGreaterThan(0);
    expect(out[3]?.blocked).toBeLessThanOrEqual(600);
    expect(r.events.some((e) => e.errorCode === "volume-blocked")).toBe(true);
    r.clock.advanceSeconds(601);
    expect((await botRound(r)).kind).toBe("pow");
  });

  it("solo issue suma: solve y redeem leen el volumen, responden 429 en blockAt y el evento es uno", async () => {
    const r = rig({ escalation: { blockAt: 2, requireGatewayAt: null } });
    await r.service.issue(REQ, IP); // volumen 1
    await expect(
      r.service.solve({ siteKey: "pk", challenge: "{}", answer: {} }, IP),
    ).resolves.toBeDefined(); // lee 1: no suma
    await expect(r.service.redeem({ siteKey: "pk", ticket: "{}" }, IP)).rejects.not.toBeInstanceOf(
      RateLimitedException,
    ); // lee 1: no suma, falla por ticket inválido
    await expect(r.service.issue(REQ, IP)).rejects.toBeInstanceOf(RateLimitedException); // 2
    await expect(r.service.issue(REQ, IP)).rejects.toBeInstanceOf(RateLimitedException); // 3
    await expect(
      r.service.solve({ siteKey: "pk", challenge: "{}", answer: {} }, IP),
    ).rejects.toBeInstanceOf(RateLimitedException);
    await expect(r.service.redeem({ siteKey: "pk", ticket: "{}" }, IP)).rejects.toBeInstanceOf(
      RateLimitedException,
    );
    expect(r.events.filter((e) => e.errorCode === "volume-blocked")).toHaveLength(1);
  });

  it("la PoW suma powBitsPerStep por tramo mientras el escalón sea pow (tope 24)", async () => {
    const r = rig({
      ladder: [{ minScore: 0, kind: "pow" }],
      powBits: { min: 10, max: 10 },
      escalation: { everyAttempts: 2, powBitsPerStep: 3, requireGatewayAt: null },
    });
    const bits: (number | undefined)[] = [];
    for (let i = 0; i < 20; i++) bits.push((await botRound(r)).bits);
    expect(bits[0]).toBe(10); // volumen 1: tramo 0
    expect(bits[1]).toBe(13); // volumen 2: tramo 1
    expect(bits[3]).toBe(16); // volumen 4: tramo 2
    expect(bits[19]).toBe(24); // tope absoluto
  });

  it("sin IP no cuenta; con la escalada apagada no cambia nada", async () => {
    const r = rig({ escalation: { everyAttempts: 2, blockAt: 3, requireGatewayAt: null } });
    for (let i = 0; i < 6; i++) expect((await r.service.issue(REQ, undefined)).kind).toBe("pow");
    const off = rig({ escalation: { enabled: false, blockAt: 2, requireGatewayAt: null } });
    for (let i = 0; i < 6; i++) expect((await botRound(off)).kind).toBe("pow");
  });

  it("compat: un sitio sin `escalation` usa los defaults (pow en los primeros pasos)", async () => {
    const r = rig({});
    expect((await botRound(r)).kind).toBe("pow");
  });
});

describe("cupo del failover del cliente", () => {
  /** Emite el desafío del gateway y lo "resuelve" declarando que el proveedor falló. */
  async function failOnce(r: Rig): Promise<unknown> {
    const issued = await r.service.issue(REQ, IP);
    return r.service.solve(
      {
        siteKey: "pk",
        challenge: JSON.stringify({
          sid: "site1",
          cid: "cid",
          kind: "gateway",
          lvl: issued.level,
          act: "default",
          host: "app.example.com",
          ipH: "",
          iat: Math.floor(r.clock.nowDate().getTime() / 1000),
          exp: Math.floor(r.clock.nowDate().getTime() / 1000) + 300,
          t0: r.clock.nowDate().getTime() - 5000,
          st: {},
        }),
        answer: { providerFailed: "provider-error" },
      },
      IP,
    );
  }

  const cfg = {
    gateway: GATEWAY,
    ladder: [{ minScore: 0, kind: "gateway" }],
    escalation: { everyAttempts: 10, failoverQuota: 2, requireGatewayAt: null },
  };

  it("acepta mientras el volumen es bajo y queda cupo; luego rechaza y sigue exigiendo el gateway", async () => {
    const r = rig(cfg);
    const first = (await failOnce(r)) as { success: boolean; next?: { kind: string } };
    expect(first.next?.kind).toBe("pow"); // failover local endurecido
    const second = (await failOnce(r)) as { next?: { kind: string } };
    expect(second.next?.kind).toBe("pow");
    const third = (await failOnce(r)) as { next?: { kind: string } };
    expect(third.next?.kind).toBe("gateway"); // cupo agotado
    expect(r.events.some((e) => e.errorCode === "gateway-client-failover-denied")).toBe(true);
  });

  it("failoverQuota 0 lo desactiva del todo", async () => {
    const r = rig({ ...cfg, escalation: { ...cfg.escalation, failoverQuota: 0 } });
    const res = (await failOnce(r)) as { next?: { kind: string } };
    expect(res.next?.kind).toBe("gateway");
  });

  it("con volumen >= everyAttempts se deniega aunque quede cupo", async () => {
    const r = rig({
      ...cfg,
      escalation: { ...cfg.escalation, everyAttempts: 3, failoverQuota: 20 },
    });
    for (let i = 0; i < 2; i++) await r.service.issue(REQ, IP); // volumen 2
    const res = (await failOnce(r)) as { next?: { kind: string } }; // issue=3, solve=4
    expect(res.next?.kind).toBe("gateway");
  });
});
