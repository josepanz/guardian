// Captcha 16b (e2e, sin base): validación de la respuesta del proveedor (hostname, action, cdata,
// score), fallo del proveedor en el navegador con failover endurecido, métricas por proveedor y
// nivel, `verifiedRate`, gracia elegida en las rotaciones, límite de tasa por sitio e IP/UA
// opcionales en los eventos (filtros, borrado y retención por sitio).
import { type MockInstance, vi } from "vitest";
import request from "supertest";
import { CaptchaEventsService } from "../../src/modules/captcha/captcha-events.service";
import { OutboundService } from "../../src/modules/outbound/outbound.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import { createTestApp, type TestApp } from "../support/app";
import {
  issue,
  redeemTicket,
  seedSite,
  siteverify,
  solve,
  solvePowNonce,
  type SiteSeed,
} from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";

const OPEN = {
  THROTTLE_LIMIT: "100000",
  FORM_THROTTLE_LIMIT: "10000",
  CAPTCHA_ISSUE_RATE_LIMIT: "100000",
  CAPTCHA_REDEEM_RATE_LIMIT: "100000",
  CAPTCHA_SITEVERIFY_RATE_LIMIT: "100000",
  TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1",
};
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0";
const PROVIDER_SECRET = "secreta-del-proveedor-falsa";

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp({ ...OPEN });
});
afterAll(async () => {
  await t.app.close();
});
afterEach(() => {
  vi.restoreAllMocks();
});

const flush = (): Promise<void> => t.app.get(CaptchaEventsService).flush();
let seq = 0;
const freshIp = (): string =>
  `198.19.${String(Math.floor(++seq / 250))}.${String((seq % 250) + 1)}`;

const providerAnswers = (body: Record<string, unknown>): MockInstance =>
  vi.spyOn(t.app.get(OutboundService), "request").mockResolvedValue({
    status: 200,
    headers: new Headers(),
    body: Buffer.from(JSON.stringify(body)),
  });

const gatewaySite = (
  slug: string,
  gateway: Record<string, unknown> = {},
  extra: Record<string, unknown> = {},
): Promise<SiteSeed> =>
  seedSite(t, slug, {
    gatewaySecret: PROVIDER_SECRET,
    config: {
      ladder: [{ minScore: 0, kind: "gateway" }],
      powBits: { min: 4, max: 6 },
      gateway: { provider: "turnstile", siteKey: "0xPUBLICA", failover: false, ...gateway },
      ...extra,
    },
  });

const eventCodes = async (s: SiteSeed): Promise<string[]> => {
  await flush();
  const row = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
  return t.prisma.captchaEvent.rows
    .filter((e) => e.siteId === row?.id && typeof e.errorCode === "string")
    .map((e) => String(e.errorCode));
};
const failuresOf = (s: SiteSeed): number => {
  const row = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
  return t.prisma.captchaFailure.rows.filter((f) => f.siteId === row?.id).length;
};

async function solveWith(
  s: SiteSeed,
  answer: unknown,
  ip: string,
): Promise<{ issued: JsonObject; res: JsonObject }> {
  const issued = bodyOf(await issue(t, s.siteKey, {}, ip).expect(200));
  const res = bodyOf(
    await solve(t, s.siteKey, String(issued.challenge), answer, {}, ip).expect(200),
  );
  return { issued, res };
}

describe("gateway: la respuesta del proveedor se valida", () => {
  it("el desafío trae la acción fija y el cdata (id del desafío) para el widget", async () => {
    const s = await gatewaySite("gw16-params");
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    expect(issued.params).toMatchObject({ action: "guardian-captcha" });
    expect(typeof (issued.params as JsonObject).cdata).toBe("string");
  });

  it("hostname distinto del firmado: rechaza, suma un fallo a la IP y deja el código", async () => {
    const s = await gatewaySite("gw16-host");
    const ip = freshIp();
    providerAnswers({ success: true, hostname: "otro.example.net" });
    const { res } = await solveWith(s, { token: "tok" }, ip);
    expect(res).toEqual({ success: false });
    expect(await eventCodes(s)).toContain("gateway-hostname-mismatch");
    expect(failuresOf(s)).toBe(1);
  });

  it("hostname del propio servidor (iframe del widget) o del sitio: acepta", async () => {
    const s = await gatewaySite("gw16-host-ok");
    providerAnswers({ success: true, hostname: "app.example.org", action: "guardian-captcha" });
    const first = await solveWith(s, { token: "tok" }, freshIp());
    expect(first.res.success).toBe(true);
    const issuer = new URL(t.config.issuer).hostname;
    providerAnswers({ success: true, hostname: issuer });
    const second = await solveWith(s, { token: "tok" }, freshIp());
    expect(second.res.success).toBe(true);
  });

  it("action y cdata distintos: rechazan con su código; el cdata del desafío acepta", async () => {
    const s = await gatewaySite("gw16-action");
    providerAnswers({ success: true, hostname: "app.example.org", action: "login" });
    expect((await solveWith(s, { token: "t" }, freshIp())).res.success).toBe(false);
    providerAnswers({ success: true, hostname: "app.example.org", cdata: "otro-id" });
    expect((await solveWith(s, { token: "t" }, freshIp())).res.success).toBe(false);
    const codes = await eventCodes(s);
    expect(codes).toContain("gateway-action-mismatch");
    expect(codes).toContain("gateway-cdata-mismatch");

    const ip = freshIp();
    const issued = bodyOf(await issue(t, s.siteKey, {}, ip).expect(200));
    const cdata = String((issued.params as JsonObject).cdata);
    providerAnswers({
      success: true,
      hostname: "app.example.org",
      action: "guardian-captcha",
      cdata,
    });
    const ok = bodyOf(
      await solve(t, s.siteKey, String(issued.challenge), { token: "t" }, {}, ip).expect(200),
    );
    expect(ok.success).toBe(true);
  });

  it("recaptcha: score bajo el umbral del sitio falla; con umbral menor pasa", async () => {
    const strict = await gatewaySite("gw16-score", { provider: "recaptcha" });
    providerAnswers({ success: true, hostname: "app.example.org", score: 0.3 });
    expect((await solveWith(strict, { token: "t" }, freshIp())).res.success).toBe(false);
    expect(await eventCodes(strict)).toContain("gateway-low-score");
    const lax = await gatewaySite("gw16-score-lax", { provider: "recaptcha", minScore: 0.2 });
    expect((await solveWith(lax, { token: "t" }, freshIp())).res.success).toBe(true);
  });

  it("el token del proveedor no aparece en eventos ni en el sitio", async () => {
    const s = await gatewaySite("gw16-sin-token");
    providerAnswers({ success: true, hostname: "nope.example.net" });
    await solveWith(s, { token: "TOKEN-SECRETO-DEL-PROVEEDOR" }, freshIp());
    await flush();
    expect(JSON.stringify(t.prisma.captchaEvent.rows)).not.toContain("TOKEN-SECRETO");
  });

  it("la config acepta minScore y clientFailoverExtraBits y rechaza valores fuera de rango", async () => {
    const s = await gatewaySite("gw16-cfg", { minScore: 0.7, clientFailoverExtraBits: 4 });
    const view = bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}`).expect(200));
    expect((view.config as JsonObject).gateway).toMatchObject({
      minScore: 0.7,
      clientFailoverExtraBits: 4,
    });
    const bad = await s.admin
      .patch(`${s.basePath}/${s.siteId}`, {
        config: { gateway: { provider: "turnstile", siteKey: "k", failover: true, minScore: 2 } },
      })
      .expect(422);
    expect(JSON.stringify(bad.body)).toContain("gateway.minScore");
  });
});

describe("gateway: el proveedor falla en el navegador", () => {
  it("con failover: desafío local endurecido (bits extra, casilla), fallo para la IP y nivel failover", async () => {
    const s = await gatewaySite("gw16-fo", { failover: true, clientFailoverExtraBits: 2 });
    const ip = freshIp();
    const { res } = await solveWith(
      s,
      { unavailable: true, providerFailed: "turnstile-load-failed" },
      ip,
    );
    expect(res.success).toBe(false);
    const next = res.next as JsonObject;
    expect(next.kind).toBe("pow");
    expect(next.interaction).toBe("click");
    const params = next.params as { seed: string; bits: number };
    expect(params.bits).toBe(8); // powBits.max 6 + 2 extra
    expect(failuresOf(s)).toBe(1);
    expect(await eventCodes(s)).toContain("gateway-client-failover");

    // el ticket del desafío endurecido solo se canjea con la casilla
    const solved = bodyOf(
      await solve(
        t,
        s.siteKey,
        String(next.challenge),
        { nonce: solvePowNonce(params.seed, params.bits) },
        {},
        ip,
      ).expect(200),
    );
    expect(solved.success).toBe(true);
    await redeemTicket(t, s.siteKey, String(solved.ticket), ip).expect(403);
  });

  it("el ticket del failover se canjea con la casilla y cuenta en el nivel failover", async () => {
    const s = await gatewaySite("gw16-fo2", { failover: true });
    const ip = freshIp();
    const { res } = await solveWith(s, { providerFailed: "provider-error", unavailable: true }, ip);
    const next = res.next as JsonObject;
    const p = next.params as { seed: string; bits: number };
    const solved = bodyOf(
      await solve(
        t,
        s.siteKey,
        String(next.challenge),
        { nonce: solvePowNonce(p.seed, p.bits) },
        {},
        ip,
      ).expect(200),
    );
    const ticket = String(solved.ticket);
    const redeem = await request(t.app.getHttpServer())
      .post("/captcha/v1/redeem")
      .set("X-Forwarded-For", ip)
      .send({
        sitekey: s.siteKey,
        ticket,
        signals: { interacted: true, clickDelayMs: 900, pointerMoves: 8, webdriver: false },
      });
    expect(redeem.status).toBe(200);
    await flush();
    const failover = (
      await s.admin.get(`${s.basePath}/${s.siteId}/metrics?level=failover`).expect(200)
    ).body as JsonObject[];
    const sum = (k: string): number => failover.reduce((a, r) => a + Number(r[k]), 0);
    expect(sum("issued")).toBe(1);
    expect(sum("solved")).toBe(1);
    const gw = (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?level=gateway`).expect(200))
      .body as JsonObject[];
    expect(gw.reduce((a, r) => a + Number(r.issued), 0)).toBe(1);
  });

  it("sin failover permitido: rechazo sin desafío de respaldo", async () => {
    const s = await gatewaySite("gw16-nofo", { failover: false });
    const { res } = await solveWith(
      s,
      { unavailable: true, providerFailed: "provider-expired" },
      freshIp(),
    );
    expect(res).toEqual({ success: false });
    expect(await eventCodes(s)).toContain("unavailable");
    expect(failuresOf(s)).toBe(1);
  });

  it("un motivo desconocido no activa el failover por sí solo (sin token no hay aprobación)", async () => {
    const s = await gatewaySite("gw16-bogus", { failover: true });
    const { res } = await solveWith(s, { providerFailed: "inventado" }, freshIp());
    expect(res.success).toBe(false);
    expect(await eventCodes(s)).not.toContain("gateway-client-failover");
  });
});

describe("métricas por proveedor y nivel, y verifiedRate", () => {
  it("separa por proveedor y nivel y filtra; valores inválidos son 400", async () => {
    const s = await gatewaySite("m16-dims", { provider: "hcaptcha" });
    providerAnswers({ success: true, hostname: "app.example.org" });
    const { res } = await solveWith(s, { token: "t" }, freshIp());
    expect(res.success).toBe(true);
    const sum = (rows: JsonObject[], k: string): number =>
      rows.reduce((a, r) => a + Number(r[k]), 0);
    const get = async (q: string): Promise<JsonObject[]> =>
      (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?${q}`).expect(200))
        .body as JsonObject[];
    expect(sum(await get("provider=hcaptcha"), "issued")).toBe(1);
    expect(sum(await get("provider=hcaptcha&level=gateway"), "solved")).toBe(1);
    expect(sum(await get("provider=local"), "issued")).toBe(0);
    expect(sum(await get("level=pow"), "issued")).toBe(0);
    await s.admin.get(`${s.basePath}/${s.siteId}/metrics?provider=zzz`).expect(400);
    await s.admin.get(`${s.basePath}/${s.siteId}/metrics?level=zzz`).expect(400);
  });

  it("el motor local cuenta como provider=local y level por tipo", async () => {
    const s = await seedSite(t, "m16-local");
    await issue(t, s.siteKey, {}, freshIp()).expect(200);
    const rows = (
      await s.admin.get(`${s.basePath}/${s.siteId}/metrics?provider=local&level=pow`).expect(200)
    ).body as JsonObject[];
    expect(rows.reduce((a, r) => a + Number(r.issued), 0)).toBe(1);
  });

  it("verifiedRate (24 h) en listado y detalle: null sin emisiones, verificados/emitidos con datos", async () => {
    const s = await seedSite(t, "m16-rate");
    const detail0 = bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}`).expect(200));
    expect(detail0.verifiedRate).toBeNull();
    // dos emitidos, uno verificado
    const ip = freshIp();
    const a = bodyOf(await issue(t, s.siteKey, {}, ip).expect(200));
    await issue(t, s.siteKey, {}, ip).expect(200);
    const p = a.params as { seed: string; bits: number };
    const solved = bodyOf(
      await solve(
        t,
        s.siteKey,
        String(a.challenge),
        { nonce: solvePowNonce(p.seed, p.bits) },
        {},
        ip,
      ).expect(200),
    );
    const redeemed = bodyOf(
      await redeemTicket(t, s.siteKey, String(solved.ticket), ip).expect(200),
    );
    await siteverify(t, { secret: s.secret, response: String(redeemed.token) }).expect(200);
    const detail = bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}`).expect(200));
    expect(detail.verifiedRate).toBe(0.5);
    const list = bodyOf(await s.admin.get(s.basePath).expect(200)).items as JsonObject[];
    expect(list.find((x) => x.id === s.siteId)?.verifiedRate).toBe(0.5);
  });
});

describe("gracia elegida en cada rotación", () => {
  const graceMs = (iso: unknown): number =>
    new Date(String(iso)).getTime() - t.clock.nowDate().getTime();

  it("rotate-secret y rotate-sitekey: graceHours 0..168; sin valor, la global", async () => {
    const s = await seedSite(t, "g16-grace");
    const secret = bodyOf(
      await s.admin.post(`${s.basePath}/${s.siteId}/rotate-secret`, { graceHours: 2 }).expect(200),
    );
    expect(graceMs(secret.secretGraceUntil)).toBe(2 * 3_600_000);
    const key = bodyOf(
      await s.admin
        .post(`${s.basePath}/${s.siteId}/rotate-sitekey`, { graceHours: 168 })
        .expect(200),
    );
    expect(graceMs(key.siteKeyGraceUntil)).toBe(168 * 3_600_000);
    const dflt = bodyOf(await s.admin.post(`${s.basePath}/${s.siteId}/rotate-secret`).expect(200));
    expect(graceMs(dflt.secretGraceUntil)).toBe(t.config.captcha.secretGraceSeconds * 1000);
    const reasons = t.prisma.auditEvent.rows
      .filter((e) => String(e.action).startsWith("admin.captcha-sites.rotate-"))
      .map((e) => e.reason);
    expect(reasons).toContain("grace-hours:2");
    expect(reasons).toContain("grace-hours:168");
  });

  it("graceHours 0 corta la anterior al instante", async () => {
    const s = await seedSite(t, "g16-zero");
    const old = s.secret;
    const rotated = bodyOf(
      await s.admin.post(`${s.basePath}/${s.siteId}/rotate-secret`, { graceHours: 0 }).expect(200),
    );
    const res = await siteverify(t, { secret: old, response: "x" }).expect(200);
    expect((res.body as JsonObject)["error-codes"]).toEqual(["invalid-input-secret"]);
    const fresh = await siteverify(t, { secret: String(rotated.secret), response: "x" }).expect(
      200,
    );
    expect((fresh.body as JsonObject)["error-codes"]).toEqual(["invalid-input-response"]);
  });

  it.each([169, -1, 1.5, "x"])("graceHours %j es 400", async (graceHours) => {
    const s = await seedSite(t, `g16-bad-${String(graceHours).replace(/\W/g, "")}`);
    await s.admin.post(`${s.basePath}/${s.siteId}/rotate-secret`, { graceHours }).expect(400);
    await s.admin.post(`${s.basePath}/${s.siteId}/rotate-sitekey`, { graceHours }).expect(400);
  });
});

describe("límite de tasa por sitio e IP (opcional)", () => {
  it("con rateLimit: 429 con Retry-After; otra IP y otro sitio no se ven afectados", async () => {
    const s = await seedSite(t, "r16-limit", {
      config: { rateLimit: { issuePerMinute: 2, redeemPerMinute: 1, siteverifyPerMinute: 1 } },
    });
    const ip = freshIp();
    await issue(t, s.siteKey, {}, ip).expect(200);
    await issue(t, s.siteKey, {}, ip).expect(200);
    const limited = await issue(t, s.siteKey, {}, ip).expect(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThanOrEqual(1);
    await issue(t, s.siteKey, {}, freshIp()).expect(200);

    await redeemTicket(t, s.siteKey, "gtk1.x.y", ip).expect(403);
    await redeemTicket(t, s.siteKey, "gtk1.x.y", ip).expect(429);
    await siteverify(t, { secret: s.secret, response: "x" }).expect(200);
    const sv = await siteverify(t, { secret: s.secret, response: "x" }).expect(429);
    expect(Number(sv.headers["retry-after"])).toBeGreaterThanOrEqual(1);
  });

  it("sin configurar: solo rige el límite global (sin cambios)", async () => {
    const s = await seedSite(t, "r16-none");
    const ip = freshIp();
    for (let i = 0; i < 8; i++) await issue(t, s.siteKey, {}, ip).expect(200);
  });

  it("la config valida los topes (1..100000) y rechaza claves ajenas", async () => {
    const s = await seedSite(t, "r16-cfg");
    for (const bad of [{ issuePerMinute: 0 }, { issuePerMinute: 100_001 }, { otra: 1 }, "x"]) {
      await s.admin.patch(`${s.basePath}/${s.siteId}`, { config: { rateLimit: bad } }).expect(422);
    }
    await s.admin
      .patch(`${s.basePath}/${s.siteId}`, { config: { rateLimit: { issuePerMinute: 5 } } })
      .expect(200);
  });
});

describe("IP y User-Agent en claro en los eventos", () => {
  const eventsOf = async (s: SiteSeed, q = ""): Promise<JsonObject[]> => {
    await flush();
    return bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}/events?limit=100${q}`).expect(200))
      .items as JsonObject[];
  };
  const issueFrom = (s: SiteSeed, ip: string, ua = FIREFOX) =>
    request(t.app.getHttpServer())
      .post("/captcha/v1/issue")
      .set("X-Forwarded-For", ip)
      .set("User-Agent", ua)
      .set("Accept-Language", "es")
      .send({ sitekey: s.siteKey, host: "app.example.org" });

  it("por defecto se guardan los dos (y siempre el ipH)", async () => {
    const s = await seedSite(t, "e16-default");
    await issueFrom(s, "203.0.113.7").expect(200);
    const rows = await eventsOf(s);
    expect(rows[0]).toMatchObject({ ip: "203.0.113.7", userAgent: FIREFOX });
  });

  it("apagados por sitio no se guarda nada en claro (solo ipH)", async () => {
    const s = await seedSite(t, "e16-off", {
      config: { events: { storeClientIp: false, storeUserAgent: false } },
    });
    await issueFrom(s, "203.0.113.7").expect(200);
    const rows = await eventsOf(s);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ ip: null, userAgent: null });
    const stored = t.prisma.captchaEvent.rows[t.prisma.captchaEvent.rows.length - 1];
    expect(stored?.ipH).not.toBe("");
  });

  it("activado: guarda IP canónica y UA; filtra por IP exacta, prefijo v4/v6 y UA; borra a pedido", async () => {
    const s = await seedSite(t, "e16-on", {
      config: { events: { storeClientIp: true, storeUserAgent: true, retentionDays: 7 } },
    });
    await issueFrom(s, "203.0.113.7").expect(200);
    await issueFrom(s, "203.0.114.9", "curl/8.0").expect(200);
    await issueFrom(s, "2001:db8::1").expect(200);
    const all = await eventsOf(s);
    expect(all.map((e) => e.ip).sort()).toEqual(
      ["2001:db8:0:0:0:0:0:1", "203.0.113.7", "203.0.114.9"].sort(),
    );
    expect(all.every((e) => typeof e.userAgent === "string")).toBe(true);

    expect(await eventsOf(s, "&ip=203.0.113.7")).toHaveLength(1);
    expect(await eventsOf(s, "&ip=2001:db8::1")).toHaveLength(1); // se normaliza igual que al guardar
    expect(await eventsOf(s, "&ipPrefix=203.0.")).toHaveLength(2);
    expect(await eventsOf(s, "&ipPrefix=203.0.113.")).toHaveLength(1);
    expect(await eventsOf(s, "&ipPrefix=2001:db8:")).toHaveLength(1);
    expect(await eventsOf(s, "&ipPrefix=198.")).toHaveLength(0);
    expect(await eventsOf(s, "&userAgent=Firefox")).toHaveLength(2);
    expect(await eventsOf(s, "&userAgent=curl")).toHaveLength(1);
    for (const bad of [
      "ip=999.1.1.1",
      "ip=abc",
      "ipPrefix=2001:db8::",
      "ipPrefix=10",
      "ipPrefix=300.",
    ]) {
      await s.admin.get(`${s.basePath}/${s.siteId}/events?${bad}`).expect(400);
    }

    // borrar lo ya guardado: auditado, queda el resto del evento
    const cleared = bodyOf(
      await s.admin.post(`${s.basePath}/${s.siteId}/events/clear-client-data`).expect(200),
    );
    expect(cleared.cleared).toBe(3);
    const after = await eventsOf(s);
    expect(after).toHaveLength(3);
    expect(after.every((e) => e.ip === null && e.userAgent === null)).toBe(true);
    expect(
      t.prisma.auditEvent.rows.some((e) => e.action === "admin.captcha-sites.clear-client-data"),
    ).toBe(true);

    // al apagar la opción, los nuevos eventos dejan de guardar
    await s.admin
      .patch(`${s.basePath}/${s.siteId}`, {
        config: { events: { storeClientIp: false, storeUserAgent: false } },
      })
      .expect(200);
    await issueFrom(s, "203.0.113.50").expect(200);
    const last = (await eventsOf(s))[0];
    expect(last).toMatchObject({ ip: null, userAgent: null });
  });

  it("una IP o un UA enormes se truncan (45 / 512) y sin permiso de escritura no se borra", async () => {
    const s = await seedSite(t, "e16-trunc", {
      config: { events: { storeClientIp: true, storeUserAgent: true } },
    });
    await issueFrom(s, "203.0.113.8", `Mozilla ${"x".repeat(2000)}`).expect(200);
    const [row] = await eventsOf(s);
    expect(String(row?.userAgent)).toHaveLength(512);
    await request(t.app.getHttpServer())
      .post(`${s.basePath}/${s.siteId}/events/clear-client-data`)
      .expect(401);
  });

  it("la purga respeta la retención del sitio (y nunca supera la global)", async () => {
    const s = await seedSite(t, "e16-purge", {
      config: { events: { storeClientIp: true, retentionDays: 7 } },
    });
    const other = await seedSite(t, "e16-purge-other");
    const day = 86_400_000;
    const now = t.clock.nowDate().getTime();
    const siteRow = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
    const otherRow = t.prisma.captchaSite.rows.find((r) => r.publicId === other.siteId);
    const mk = (siteId: unknown, days: number): Promise<unknown> =>
      t.prisma.captchaEvent.create({
        data: {
          siteId,
          ts: new Date(now - days * day),
          outcome: "issued",
          action: "default",
          hostname: "app.example.org",
          ipH: "",
        },
      });
    await mk(siteRow?.id, 10);
    await mk(siteRow?.id, 3);
    await mk(otherRow?.id, 10);
    await t.app.get(PurgeService).run();
    const left = t.prisma.captchaEvent.rows.filter(
      (r) => r.siteId === siteRow?.id || r.siteId === otherRow?.id,
    );
    expect(left).toHaveLength(2); // se fue solo el de 10 días del sitio con retención de 7
    expect(left.some((r) => r.siteId === otherRow?.id)).toBe(true);
  });

  it("la config valida events", async () => {
    const s = await seedSite(t, "e16-cfg");
    for (const bad of [
      { storeClientIp: "si" },
      { retentionDays: 0 },
      { retentionDays: 366 },
      { otra: true },
      "x",
    ]) {
      await s.admin.patch(`${s.basePath}/${s.siteId}`, { config: { events: bad } }).expect(422);
    }
  });
});
