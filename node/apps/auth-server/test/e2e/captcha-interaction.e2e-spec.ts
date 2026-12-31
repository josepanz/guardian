// Captcha 15b (e2e, sin base): casilla (clickMode never/always/risk) y su claim, señales de
// interacción y su puntaje, sitio suspendido (reject/bypass), log de eventos (endpoint, filtros,
// paginado, misma IP), métricas con navegador/SO y purga por retención.
import request from "supertest";
import { CaptchaEventsService } from "../../src/modules/captcha/captcha-events.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import { createTestApp, type TestApp } from "../support/app";
import { seedSite, siteverify, solvePowNonce, type SiteSeed } from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";

const OPEN = {
  THROTTLE_LIMIT: "100000",
  FORM_THROTTLE_LIMIT: "10000",
  TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1",
};
const CHROME_WIN =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
const FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0";

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp({ ...OPEN });
});
afterAll(async () => {
  await t.app.close();
});

interface Client {
  readonly ip?: string;
  readonly ua?: string | null; // null = sin User-Agent
  readonly lang?: string | null;
}

const post = (path: string, body: JsonObject, c: Client = {}): request.Test => {
  let req = request(t.app.getHttpServer()).post(path);
  if (c.ip !== undefined) req = req.set("X-Forwarded-For", c.ip);
  req = req.set("User-Agent", c.ua === null ? "" : (c.ua ?? CHROME_WIN));
  if (c.lang !== null) req = req.set("Accept-Language", c.lang ?? "es-AR,es;q=0.9");
  return req.send(body);
};

const issueFor = async (s: SiteSeed, c: Client = {}, extra: JsonObject = {}): Promise<JsonObject> =>
  bodyOf(
    await post(
      "/captcha/v1/issue",
      { sitekey: s.siteKey, host: "app.example.org", ...extra },
      c,
    ).expect(200),
  );

let seq = 0;
/** IP nueva: cada flujo parte sin historial de fallos (la escalera de riesgo es por IP). */
const freshIp = (): string =>
  `198.18.${String(Math.floor(++seq / 250))}.${String((seq % 250) + 1)}`;

/** issue + solve del pow; devuelve el ticket. */
async function ticketFor(s: SiteSeed, c: Client = {}, extra: JsonObject = {}): Promise<string> {
  const issued = await issueFor(s, c, extra);
  if (issued.kind !== "pow") throw new Error(`se esperaba pow, llegó ${String(issued.kind)}`);
  const p = issued.params as { seed: string; bits: number };
  const solved = bodyOf(
    await post(
      "/captcha/v1/solve",
      {
        sitekey: s.siteKey,
        challenge: String(issued.challenge),
        answer: { nonce: solvePowNonce(p.seed, p.bits) },
      },
      c,
    ).expect(200),
  );
  expect(solved.success).toBe(true);
  return String(solved.ticket);
}

interface Flow {
  readonly ticket: string;
  readonly client: Client;
  readonly redeem: (signals?: JsonObject) => request.Test;
}

/** Flujo issue + solve desde una IP propia; `redeem` canjea con las señales dadas. */
async function flow(s: SiteSeed, c: Client = {}, extra: JsonObject = {}): Promise<Flow> {
  const client = { ...c, ip: c.ip ?? freshIp() };
  const ticket = await ticketFor(s, client, extra);
  return { ticket, client, redeem: (signals) => redeem(s, ticket, signals, client) };
}

const redeem = (s: SiteSeed, ticket: string, signals?: JsonObject, c: Client = {}): request.Test =>
  post(
    "/captcha/v1/redeem",
    { sitekey: s.siteKey, ticket, ...(signals === undefined ? {} : { signals }) },
    c,
  );

const flushEvents = (): Promise<void> => t.app.get(CaptchaEventsService).flush();
const patchConfig = (s: SiteSeed, config: JsonObject) =>
  s.admin.patch(`${s.basePath}/${s.siteId}`, { config }).expect(200);

describe("captcha: casilla y claim de click", () => {
  it("clickMode never (default): el issue responde auto y el canje no pide señales", async () => {
    const s = await seedSite(t, "ix-never");
    expect((await issueFor(s)).interaction).toBe("auto");
    await (await flow(s)).redeem().expect(200);
  });

  it("clickMode always: el desafío registra el claim y el canje sin interacción válida falla", async () => {
    const s = await seedSite(t, "ix-always", { config: { interaction: { clickMode: "always" } } });
    expect((await issueFor(s)).interaction).toBe("click");
    await flow(s).then((f) => f.redeem().expect(403)); // sin señales
    await flow(s).then((f) => f.redeem({ interacted: false }).expect(403));
    const ok = await (await flow(s)).redeem({ interacted: true, clickDelayMs: 900 });
    expect(ok.status).toBe(200);
    expect(String(bodyOf(ok).token).startsWith("gct1.")).toBe(true);
    await flushEvents();
    const codes = t.prisma.captchaEvent.rows.filter((r) => r.errorCode === "click_required");
    expect(codes.length).toBeGreaterThanOrEqual(2);
  });

  it("clickMode risk: UA vacío/headless o sin Accept-Language exigen click; un navegador normal no", async () => {
    const s = await seedSite(t, "ix-risk", { config: { interaction: { clickMode: "risk" } } });
    expect((await issueFor(s)).interaction).toBe("auto");
    expect((await issueFor(s, { ua: null })).interaction).toBe("click");
    expect((await issueFor(s, { ua: "Mozilla/5.0 HeadlessChrome/130" })).interaction).toBe("click");
    expect((await issueFor(s, { lang: null })).interaction).toBe("click");
  });

  it("clickMode risk: un puntaje de riesgo >= riskThreshold exige click", async () => {
    const s = await seedSite(t, "ix-risk-score", {
      config: {
        interaction: { clickMode: "risk", riskThreshold: 35 },
        scoring: { perFailure: 20 },
      },
    });
    const ip = "203.0.113.41";
    const failOnce = async (): Promise<void> => {
      const issued = await issueFor(s, { ip });
      await post(
        "/captcha/v1/solve",
        { sitekey: s.siteKey, challenge: String(issued.challenge), answer: { nonce: "x" } },
        { ip },
      ).expect(200);
    };
    await failOnce();
    expect((await issueFor(s, { ip })).interaction).toBe("auto"); // 20 < 35
    await failOnce();
    expect((await issueFor(s, { ip })).interaction).toBe("click"); // 40 >= 35
  });
});

describe("captcha: señales de interacción", () => {
  it("valida rangos y claves del lado del servidor", async () => {
    const s = await seedSite(t, "sig-valid");
    const ticket = "x".repeat(10);
    for (const bad of [
      { clickDelayMs: -1 },
      { pointerMoves: 99_999 },
      { solveMs: 1e9 },
      { interacted: "yes" },
      { desconocida: 1 },
    ]) {
      await redeem(s, ticket, bad).expect(400);
    }
  });

  it("el peso configurable de cada señal suma: webdriver con peso 100 rechaza; con el default pasa", async () => {
    const s = await seedSite(t, "sig-weights");
    await (await flow(s)).redeem({ webdriver: true }).expect(200); // 40 < 100
    await patchConfig(s, { scoring: { webdriver: 100 } });
    await (await flow(s)).redeem({ webdriver: true }).expect(403);
    await (await flow(s)).redeem({ webdriver: false }).expect(200);
    await flushEvents();
    expect(t.prisma.captchaEvent.rows.some((r) => r.errorCode === "risk_signals")).toBe(true);
  });

  it("con click exigido, clickTooFast y noPointerMoves suman pero no rechazan solos; sumados al riesgo escalan la próxima emisión", async () => {
    const s = await seedSite(t, "sig-click", {
      config: {
        interaction: { clickMode: "always", riskThreshold: 25 },
        scoring: { perFailure: 20, clickTooFast: 20, noPointerMoves: 10 },
      },
    });
    const ip = "203.0.113.42";
    const ticket = await ticketFor(s, { ip });
    await redeem(s, ticket, { interacted: true, clickDelayMs: 10, pointerMoves: 0 }, { ip }).expect(
      200,
    ); // 30 >= 25: pasa, pero la IP suma un fallo
    const next = await issueFor(s, { ip });
    expect(next.kind).toBe("pow"); // 1 fallo = 20 < 35
    await redeem(
      s,
      await ticketFor(s, { ip }),
      { interacted: true, clickDelayMs: 10, pointerMoves: 0 },
      { ip },
    ).expect(200);
    expect((await issueFor(s, { ip })).kind).toBe("arithmetic"); // 2 fallos = 40 >= 35
  });
});

describe("captcha: sitio suspendido", () => {
  it("reject (default): el issue responde 404 y queda el evento rejected-suspended", async () => {
    const s = await seedSite(t, "susp-reject");
    await s.admin.patch(`${s.basePath}/${s.siteId}`, { status: "suspended" }).expect(200);
    await post("/captcha/v1/issue", { sitekey: s.siteKey, host: "app.example.org" }).expect(404);
    await flushEvents();
    expect(t.prisma.captchaEvent.rows.some((r) => r.outcome === "rejected-suspended")).toBe(true);
    // siteverify con la secreta de un sitio suspendido (sin bypass) sigue fallando
    const sv = bodyOf(await siteverify(t, { secret: s.secret, response: "x" }).expect(200));
    expect(sv["error-codes"]).toEqual(["invalid-input-secret"]);
  });

  it("bypass: issue nivel bypass, siteverify success con metadata.bypass y auditoría del cambio", async () => {
    const s = await seedSite(t, "susp-bypass");
    await s.admin
      .patch(`${s.basePath}/${s.siteId}`, {
        status: "suspended",
        config: { onSuspended: "bypass" },
      })
      .expect(200);
    expect(
      t.prisma.auditEvent.rows.some(
        (e) => e.action === "admin.captcha-sites.on-suspended" && e.reason === "bypass-enabled",
      ),
    ).toBe(true);
    const issued = await issueFor(s);
    expect(issued).toMatchObject({ kind: "bypass", interaction: "auto" });
    const solved = bodyOf(
      await post("/captcha/v1/solve", {
        sitekey: s.siteKey,
        challenge: String(issued.challenge),
        answer: {},
      }).expect(200),
    );
    expect(solved.success).toBe(true);
    const token = String(bodyOf(await redeem(s, String(solved.ticket)).expect(200)).token);
    const ok = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(ok).toMatchObject({ success: true, metadata: { kind: "bypass", bypass: true } });
    await flushEvents();
    expect(t.prisma.captchaEvent.rows.filter((r) => r.outcome === "bypass").length).toBeGreaterThan(
      0,
    );
  });

  it("un token de bypass deja de valer al reactivar el sitio", async () => {
    const s = await seedSite(t, "susp-bypass-off");
    await s.admin
      .patch(`${s.basePath}/${s.siteId}`, {
        status: "suspended",
        config: { onSuspended: "bypass" },
      })
      .expect(200);
    const issued = await issueFor(s);
    const solved = bodyOf(
      await post("/captcha/v1/solve", {
        sitekey: s.siteKey,
        challenge: String(issued.challenge),
        answer: {},
      }).expect(200),
    );
    const token = String(bodyOf(await redeem(s, String(solved.ticket)).expect(200)).token);
    await s.admin.patch(`${s.basePath}/${s.siteId}`, { status: "active" }).expect(200);
    const sv = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(sv.success).toBe(false);
  });
});

describe("captcha: eventos y métricas", () => {
  let s: SiteSeed;
  beforeAll(async () => {
    s = await seedSite(t, "ev-site", {
      // `localhost`: host de la login-ui de los tests (resguardo del login propio).
      allowedHosts: ["app.example.org", "*.example.net", "localhost"],
      config: { enforcedActions: ["login"], interaction: { clickMode: "always" } },
    });
    // 3 flujos completos con IPs/UAs distintos + un fallo
    for (const [ip, ua] of [
      ["198.51.100.1", CHROME_WIN],
      ["198.51.100.1", CHROME_WIN],
      ["198.51.100.2", FIREFOX_LINUX],
    ] as const) {
      const c = { ip, ua };
      const ticket = await ticketFor(s, c, { action: "login" });
      const token = String(
        bodyOf(await redeem(s, ticket, { interacted: true }, c).expect(200)).token,
      );
      expect(bodyOf(await siteverify(t, { secret: s.secret, response: token })).success).toBe(true);
    }
    const bad = await issueFor(s, { ip: "198.51.100.3" });
    await post(
      "/captcha/v1/solve",
      { sitekey: s.siteKey, challenge: String(bad.challenge), answer: { nonce: "x" } },
      { ip: "198.51.100.3" },
    ).expect(200);
    await flushEvents();
  });

  const events = (q = ""): request.Test => s.admin.get(`${s.basePath}/${s.siteId}/events${q}`);

  it("lista, filtra por outcome (varios), pagina y nunca devuelve ipH", async () => {
    const all = await events("?limit=100").expect(200);
    const items = bodyOf(all).items as JsonObject[];
    expect(items.length).toBeGreaterThanOrEqual(10);
    expect(all.text).not.toMatch(/ipH|ip_h/);
    const only = bodyOf(await events("?outcome=failed").expect(200)).items as JsonObject[];
    expect(only.length).toBe(1);
    expect(only[0]).toMatchObject({ outcome: "failed", browser: "chrome", os: "windows" });
    const two = bodyOf(await events("?outcome=failed,verified").expect(200)).items as JsonObject[];
    expect(new Set(two.map((e) => e.outcome))).toEqual(new Set(["failed", "verified"]));
    const p1 = bodyOf(await events("?limit=4").expect(200));
    expect((p1.items as JsonObject[]).length).toBe(4);
    const p2 = bodyOf(await events(`?limit=4&cursor=${String(p1.nextCursor)}`).expect(200));
    const ids1 = (p1.items as JsonObject[]).map((e) => e.id);
    expect((p2.items as JsonObject[]).some((e) => ids1.includes(e.id))).toBe(false);
    await events("?limit=101").expect(400);
    await events("?outcome=nope").expect(400);
  });

  it("filtra por acción, hostname y 'misma IP que el evento X'", async () => {
    const login = bodyOf(await events("?action=login&outcome=solved").expect(200))
      .items as JsonObject[];
    expect(login.length).toBe(3);
    const host = bodyOf(await events("?hostname=otro.example.net").expect(200))
      .items as JsonObject[];
    expect(host).toHaveLength(0);
    const ref = login.find((e) => e.browser === "firefox");
    if (ref === undefined) throw new Error("falta el evento de Firefox");
    const same = bodyOf(await events(`?sameIpAs=${String(ref.id)}`).expect(200))
      .items as JsonObject[];
    expect(same.length).toBeGreaterThan(0);
    expect(same.every((e) => e.browser === "firefox")).toBe(true); // esa IP solo usó Firefox
    const none = bodyOf(await events("?sameIpAs=00000000-0000-4000-8000-000000000000").expect(200))
      .items as JsonObject[];
    expect(none).toHaveLength(0);
  });

  it("exige permiso y sesión de administración", async () => {
    await request(t.app.getHttpServer()).get(`${s.basePath}/${s.siteId}/events`).expect(401);
  });

  it("métricas con dimensiones: filtra por navegador, SO y acción; cuenta escalados", async () => {
    const sum = (rows: JsonObject[], k: string): number =>
      rows.reduce((a, r) => a + Number(r[k]), 0);
    const total = (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?hours=24`).expect(200))
      .body as JsonObject[];
    expect(sum(total, "issued")).toBe(4);
    const ff = (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?browser=firefox`).expect(200))
      .body as JsonObject[];
    expect(sum(ff, "issued")).toBe(1);
    const linux = (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?os=linux`).expect(200))
      .body as JsonObject[];
    expect(sum(linux, "issued")).toBe(1);
    const login = (await s.admin.get(`${s.basePath}/${s.siteId}/metrics?action=login`).expect(200))
      .body as JsonObject[];
    expect(sum(login, "issued")).toBe(3);
    await s.admin.get(`${s.basePath}/${s.siteId}/metrics?browser=netscape`).expect(400);
    expect(sum(total, "escalated")).toBe(0);
  });

  it("la purga borra los eventos más viejos que CAPTCHA_EVENTS_RETENTION_DAYS", async () => {
    const siteRow = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
    const old = new Date(t.clock.nowDate().getTime() - 31 * 86_400_000);
    await t.prisma.captchaEvent.create({
      data: {
        siteId: siteRow?.id,
        ts: old,
        outcome: "issued",
        action: "default",
        hostname: "app.example.org",
        ipH: "",
      },
    });
    const before = t.prisma.captchaEvent.rows.length;
    await t.app.get(PurgeService).run();
    expect(t.prisma.captchaEvent.rows.length).toBe(before - 1);
    expect(t.prisma.captchaEvent.rows.every((r) => (r.ts as Date) > old)).toBe(true);
  });
});
