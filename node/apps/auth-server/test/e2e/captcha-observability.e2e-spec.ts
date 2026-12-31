// Captcha 1.13.0 (e2e, sin base): origen informado por un backend de confianza, traza por `cid`,
// proveedor y códigos finos en los eventos, métricas nuevas, filtros de sitios, top y exportación,
// `cdata`, `providerRender: host`, apariencia del gateway, purga por lotes y campo señuelo.
import { type MockInstance, vi } from "vitest";
import request from "supertest";
import { CaptchaEventsService } from "../../src/modules/captcha/captcha-events.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import { OutboundService } from "../../src/modules/outbound/outbound.service";
import {
  basicAuth,
  createClient,
  seedApiWorld,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import {
  issue,
  obtainToken,
  redeemTicket,
  solve,
  solveIssuedPow,
  siteverify,
  type SiteSeed,
} from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";
import {
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  csrfFor,
  newPkce,
  postInteraction,
  seedClient,
  seedWorld,
  startInteraction,
} from "../support/oauth-fixtures";

const OPEN = {
  THROTTLE_LIMIT: "100000",
  FORM_THROTTLE_LIMIT: "10000",
  CAPTCHA_ISSUE_RATE_LIMIT: "100000",
  CAPTCHA_REDEEM_RATE_LIMIT: "100000",
  CAPTCHA_SITEVERIFY_RATE_LIMIT: "100000",
};
const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
const POW = { ladder: [{ minScore: 0, kind: "pow" }], powBits: { min: 4, max: 4 } };

describe("captcha 1.13: observabilidad y contrato del widget", () => {
  let t: TestApp;
  let w: ApiWorld;
  let other: ApiWorld;

  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
    w = await seedApiWorld(t, "obs");
    other = await seedApiWorld(t, "obs-otro");
  });
  afterAll(async () => {
    await t.app.close();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  let n = 0;
  async function newSite(
    config: Record<string, unknown> = {},
    body: Record<string, unknown> = {},
  ): Promise<SiteSeed> {
    n += 1;
    const basePath = `${w.base}/captcha-sites`;
    const res = bodyOf(
      await w.admin
        .post(basePath, {
          name: `sitio-${String(n)}`,
          allowedHosts: ["app.example.org"],
          config: { ...POW, ...config },
          ...body,
        })
        .expect(201),
    );
    return {
      siteId: String(res.id),
      siteKey: String(res.siteKey),
      secret: String(res.secret),
      basePath,
    } as SiteSeed;
  }

  const flush = (): Promise<void> => t.app.get(CaptchaEventsService).flush();
  const url = (s: SiteSeed, rest: string): string => `${s.basePath}/${s.siteId}/${rest}`;
  const events = async (s: SiteSeed, q = ""): Promise<JsonObject> => {
    await flush();
    const limit = q.includes("limit=") ? "" : "limit=100";
    const query = `${limit}${q}`.replace(/^&/, "");
    return bodyOf(await w.admin.get(url(s, `events?${query}`)).expect(200));
  };
  const items = async (s: SiteSeed, q = ""): Promise<JsonObject[]> =>
    (await events(s, q)).items as JsonObject[];

  const forwarder = (world: ApiWorld, scopes: string[]): Promise<CreatedClient> =>
    createClient(world, {
      name: `bff-${String((n += 1))}`,
      allowedAuthModes: ["basic"],
      scopes,
    });

  const verifyWith = (
    form: Record<string, string>,
    headers: Record<string, string>,
  ): request.Test => siteverify(t, form).set(headers);

  const origin = (c: CreatedClient): Record<string, string> => ({
    Authorization: basicAuth(c.clientId, String(c.secret)),
    "x-guardian-client-ip": "203.0.113.44",
    "x-guardian-client-user-agent": CHROME,
  });

  it("remoteua se guarda con su navegador y SO; cid une la traza; provider y filtros", async () => {
    const s = await newSite();
    const token = await obtainToken(t, s.siteKey);
    const form = { secret: s.secret, response: token, remoteua: CHROME };
    const ok = bodyOf(await siteverify(t, form).expect(200));
    expect(ok).toMatchObject({ success: true, cdata: "", metadata: { provider: "local" } });
    await siteverify(t, { secret: s.secret, response: token, remoteua: "x".repeat(900) }).expect(
      200,
    );

    const [verified] = await items(s, "&outcome=verified");
    expect(verified).toMatchObject({
      userAgent: CHROME,
      browser: "chrome",
      os: "windows",
      provider: "local",
    });
    const [dup] = await items(s, "&outcome=duplicate");
    expect(dup).toMatchObject({ errorCode: "already-verified" });
    expect(String(dup?.userAgent)).toHaveLength(512);

    const trace = await items(s, `&cid=${String(verified?.cid)}`);
    expect(trace.map((e) => e.outcome).sort()).toEqual([
      "duplicate",
      "issued",
      "solved",
      "verified",
    ]);
    expect(await items(s, "&provider=local&kind=pow&level=0")).toHaveLength(4);
    expect(await items(s, "&provider=turnstile")).toHaveLength(0);
    expect(await items(s, "&errorCode=already-verified&browser=other&os=other")).toHaveLength(1);
    expect(await items(s, "&browser=chrome&os=windows&outcome=verified")).toHaveLength(1);
    await w.admin.get(url(s, "events?provider=nadie")).expect(400);

    const page = await events(s, "&withTotal=true&limit=1");
    expect(page).toMatchObject({ total: 4, totalCapped: false });
    expect(await events(s)).not.toHaveProperty("total");
  });

  it("códigos finos: token-expired, site-mismatch y already-redeemed (la respuesta pública no cambia)", async () => {
    const a = await newSite();
    const b = await newSite();
    const token = await obtainToken(t, a.siteKey);
    const mismatch = bodyOf(await siteverify(t, { secret: b.secret, response: token }));
    expect(mismatch["error-codes"]).toEqual(["invalid-input-response"]);
    expect((await items(b))[0]).toMatchObject({ errorCode: "site-mismatch" });
    expect((await items(b))[0]?.cid).toBeTruthy();

    const issued = bodyOf(await issue(t, a.siteKey).expect(200));
    const solved = await solveIssuedPow(t, a.siteKey, issued);
    await redeemTicket(t, a.siteKey, String(solved.ticket)).expect(200);
    await redeemTicket(t, a.siteKey, String(solved.ticket)).expect(403);
    expect(await items(a, "&errorCode=already-redeemed")).toHaveLength(1);

    t.clock.advanceSeconds(601);
    await w.refresh();
    const late = bodyOf(await siteverify(t, { secret: a.secret, response: token }));
    expect(late["error-codes"]).toEqual(["timeout-or-duplicate"]);
    const [expired] = await items(a, "&errorCode=token-expired");
    expect(expired?.cid).toBeTruthy();
  });

  it("cabeceras de origen: solo con un API Client del tenant y el scope", async () => {
    // Sin ligadura de IP: el "navegador" de la prueba no sale de la IP que informa el backend.
    const s = await newSite({ bindIp: false });
    const trusted = await forwarder(w, ["captcha:forward-client-origin"]);
    const noScope = await forwarder(w, ["captcha:read"]);
    const foreign = await forwarder(other, ["captcha:forward-client-origin"]);
    const run = async (headers: Record<string, string>): Promise<JsonObject> => {
      const token = await obtainToken(t, s.siteKey);
      expect(
        bodyOf(await verifyWith({ secret: s.secret, response: token }, headers).expect(200)),
      ).toMatchObject({ success: true });
      const [last = {}] = await items(s, "&outcome=verified");
      return last;
    };
    for (const headers of [
      { "x-guardian-client-ip": "203.0.113.44", "x-guardian-client-user-agent": CHROME },
      origin(noScope),
      origin(foreign),
      { ...origin(trusted), Authorization: basicAuth(trusted.clientId, "mala") },
    ]) {
      const e = await run(headers);
      expect(e.ip).not.toBe("203.0.113.44");
      expect(e.userAgent).not.toBe(CHROME);
    }
    t.clock.advanceSeconds(1);
    const ok = await run(origin(trusted));
    const all = await items(s, "&ip=203.0.113.44");
    expect(all).toHaveLength(1);
    expect(all[0]).toMatchObject({ userAgent: CHROME, browser: "chrome" });
    expect(ok).toBeDefined();
    // también en el flujo del widget cuando el backend hace de proxy
    await issue(t, s.siteKey).set(origin(trusted)).expect(200);
    expect(await items(s, "&ip=203.0.113.44&outcome=issued")).toHaveLength(1);
    // una IP que no es IP se descarta sin romper la verificación
    const bad = await run({ ...origin(trusted), "x-guardian-client-ip": "no-es-ip" });
    expect(bad.ip).not.toBe("no-es-ip");
  });

  it("métricas: contadores nuevos, totals y ventana from/to", async () => {
    const s = await newSite();
    const token = await obtainToken(t, s.siteKey);
    await siteverify(t, { secret: s.secret, response: token }).expect(200);
    await siteverify(t, { secret: s.secret, response: token }).expect(200);
    await siteverify(t, { secret: s.secret, response: "basura" }).expect(200);
    const plain: unknown = (await w.admin.get(url(s, "metrics")).expect(200)).body;
    expect(Array.isArray(plain)).toBe(true);
    const res = bodyOf(await w.admin.get(url(s, "metrics?totals=true")).expect(200));
    expect(res.totals).toMatchObject({
      issued: 1,
      redeemed: 1,
      verified: 1,
      duplicate: 1,
      invalid: 1,
      expired: 0,
      bypass: 0,
    });
    const now = t.clock.nowDate().getTime();
    const iso = (ms: number): string => new Date(ms).toISOString();
    const window = await w.admin
      .get(url(s, `metrics?from=${iso(now - 3_600_000)}&to=${iso(now)}&totals=true`))
      .expect(200);
    expect(bodyOf(window).totals).toMatchObject({ verified: 1 });
    const past = await w.admin
      .get(url(s, `metrics?to=${iso(now - 48 * 3_600_000)}&totals=true`))
      .expect(200);
    expect(bodyOf(past).totals).toMatchObject({ verified: 0 });
    await w.admin.get(url(s, `metrics?from=${iso(now)}&to=${iso(now - 1000)}`)).expect(400);
    await w.admin.get(url(s, `metrics?from=${iso(now - 721 * 3_600_000)}`)).expect(400);
    await w.admin.get(url(s, "metrics?from=ayer")).expect(400);
  });

  it("listado de sitios: search, status, provider, mode y hostname", async () => {
    const s = await newSite(
      { widget: { mode: "invisible" } },
      { name: "Zanahoria", allowedHosts: ["*.example.net"] },
    );
    const ids = async (q: string): Promise<unknown[]> =>
      (
        bodyOf(await w.admin.get(`${w.base}/captcha-sites?${q}`).expect(200)).items as JsonObject[]
      ).map((x) => x.id);
    expect(await ids("search=zanaho")).toEqual([s.siteId]);
    expect(await ids("search=example.net")).toEqual([s.siteId]);
    expect(await ids("hostname=a.example.net")).toEqual([s.siteId]);
    expect(await ids("mode=invisible")).toEqual([s.siteId]);
    expect(await ids("mode=invisible&status=suspended")).toEqual([]);
    expect(await ids("provider=turnstile&search=zanaho")).toEqual([]);
    expect(await ids("provider=local&search=zanaho")).toEqual([s.siteId]);
    await w.admin.get(`${w.base}/captcha-sites?mode=otro`).expect(400);
  });

  it("top y exportación (CSV sin fórmulas y NDJSON), auditada", async () => {
    const s = await newSite();
    for (const ua of ["=HYPERLINK(1)", "=HYPERLINK(1)", "curl/8.0"]) {
      await issue(t, s.siteKey).set("User-Agent", ua).expect(200);
    }
    await flush();
    const top = bodyOf(await w.admin.get(url(s, "events/top?by=userAgent")).expect(200));
    expect(top).toEqual({
      by: "userAgent",
      items: [
        { value: "=HYPERLINK(1)", count: 2 },
        { value: "curl/8.0", count: 1 },
      ],
    });
    const limited = bodyOf(await w.admin.get(url(s, "events/top?by=ipH&limit=1")).expect(200));
    expect(limited.items).toHaveLength(1);
    await w.admin.get(url(s, "events/top?by=cid")).expect(400);
    await w.admin.get(url(s, "events/top")).expect(400);

    const csv = await w.admin.get(url(s, "events/export")).expect(200);
    expect(csv.headers["content-type"]).toContain("text/csv");
    expect(csv.headers["content-disposition"]).toContain("captcha-events.csv");
    const lines = csv.text.trim().split("\r\n");
    expect(lines).toHaveLength(4);
    expect(lines[0]?.startsWith("id,ts,outcome")).toBe(true);
    expect(csv.text).toContain("'=HYPERLINK(1)");
    expect(csv.text).not.toMatch(/,=HYPERLINK/);
    const nd = await w.admin
      .get(url(s, "events/export?format=ndjson&userAgent=curl"))
      .buffer(true)
      .parse((r, done) => {
        let out = "";
        r.on("data", (c: Buffer) => (out += c.toString("utf8")));
        r.on("end", () => {
          done(null, out);
        });
      })
      .expect(200);
    const parsed = String(nd.body).trim().split("\n");
    expect(parsed).toHaveLength(1);
    expect(JSON.parse(parsed[0] ?? "{}")).toMatchObject({ userAgent: "curl/8.0" });
    await w.admin.get(url(s, "events/export?ip=abc")).expect(400);
    await w.admin.get(url(s, "events/export?format=xml")).expect(400);
    await request(t.app.getHttpServer()).get(url(s, "events/export")).expect(401);
    expect(
      t.prisma.auditEvent.rows.some((e) => e.action === "admin.captcha-sites.export-events"),
    ).toBe(true);
  });

  it("cdata del integrador: viaja firmado y siteverify lo devuelve", async () => {
    const s = await newSite();
    const token = await obtainToken(t, s.siteKey, { cdata: "pedido-42" });
    expect(
      bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200)),
    ).toMatchObject({ success: true, cdata: "pedido-42" });
    await issue(t, s.siteKey, { cdata: "con espacio" }).expect(400);
    await issue(t, s.siteKey, { cdata: "a".repeat(256) }).expect(400);
    const frame = await request(t.app.getHttpServer())
      .get("/captcha/v1/frame")
      .query({ sitekey: s.siteKey, origin: "https://app.example.org", cdata: "pedido-42" })
      .expect(200);
    expect(frame.text).toContain('data-cdata="pedido-42"');
    expect(frame.text).toContain('data-provider-render="frame"');
  });

  it("frame: pie del sitio escapado, minVerifyingMs y locale xx-YY normalizado al idioma base", async () => {
    const s = await newSite({
      defaultLocale: "pt",
      widget: {
        minVerifyingMs: 1200,
        footer: {
          text: `Protegido por "Example" & co`,
          linkText: "Privacidad",
          linkUrl: "https://example.com/privacidad?a=1&b=2",
        },
      },
    });
    const get = (query: Record<string, string>): request.Test =>
      request(t.app.getHttpServer())
        .get("/captcha/v1/frame")
        .query({ sitekey: s.siteKey, origin: "https://app.example.org", ...query });
    const frame = await get({ locale: "es-PY" }).expect(200);
    expect(frame.text).toContain('data-locale="es"');
    expect(frame.text).toContain('<html lang="es">');
    expect(frame.text).toContain('data-default-locale="pt"');
    expect(frame.text).toContain('data-min-verifying-ms="1200"');
    expect(frame.text).toContain('data-footer-text="Protegido por &quot;Example&quot; &amp; co"');
    expect(frame.text).toContain(
      'data-footer-link-url="https://example.com/privacidad?a=1&amp;b=2"',
    );
    expect((await get({ locale: "pt_BR" }).expect(200)).text).toContain('data-locale="pt"');
    // sin locale rige el del sitio
    expect((await get({}).expect(200)).text).toContain('data-locale="pt"');
    await get({ locale: "es-PY-x-<b>" }).expect(400);
    await get({ locale: "espanol" }).expect(400);
    // issue también acepta la forma larga (widgets anteriores)
    await issue(t, s.siteKey, { locale: "es-PY" }).expect(200);
    // el pie con HTML no entra por la API de administración
    const bad = await w.admin
      .patch(`${s.basePath}/${s.siteId}`, { config: { widget: { footer: { text: "<b>x</b>" } } } })
      .expect(422);
    expect(JSON.stringify(bad.body)).toContain("widget.footer.text");
  });

  const providerAnswers = (body: Record<string, unknown>): MockInstance =>
    vi.spyOn(t.app.get(OutboundService), "request").mockResolvedValue({
      status: 200,
      headers: new Headers(),
      body: Buffer.from(JSON.stringify(body)),
    });

  it("providerRender host: el host del servidor de captcha ya no vale; appearance viaja al widget", async () => {
    const gateway = {
      ladder: [{ minScore: 0, kind: "gateway" }],
      gateway: {
        provider: "turnstile",
        siteKey: "0xPUBLICA",
        failover: false,
        appearance: "interaction-only",
      },
    };
    const secret = { gatewaySecret: "secreta-del-proveedor-falsa" };
    const framed = await newSite(gateway, secret);
    const hosted = await newSite({ ...gateway, widget: { providerRender: "host" } }, secret);
    const attempt = async (s: SiteSeed, hostname: string): Promise<boolean> => {
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      expect(issued.params).toMatchObject({ appearance: "interaction-only" });
      providerAnswers({ success: true, hostname });
      const res = bodyOf(
        await solve(t, s.siteKey, String(issued.challenge), { token: "tk" }).expect(200),
      );
      return res.success === true;
    };
    const issued = bodyOf(await issue(t, hosted.siteKey).expect(200));
    expect(issued.params).toMatchObject({ providerRender: "host" });
    expect(await attempt(framed, "localhost")).toBe(true); // host del issuer: dentro del iframe
    expect(await attempt(hosted, "localhost")).toBe(false);
    expect(await attempt(hosted, "app.example.org")).toBe(true);
    const view = bodyOf(await w.admin.get(`${hosted.basePath}/${hosted.siteId}`).expect(200));
    expect(view.config).toMatchObject({
      widget: { mode: "managed", providerRender: "host" },
      gateway: { appearance: "interaction-only" },
    });
    for (const config of [
      { widget: { providerRender: "otro" } },
      { gateway: { ...gateway.gateway, appearance: "nunca" } },
    ]) {
      await w.admin.patch(`${hosted.basePath}/${hosted.siteId}`, { config }).expect(422);
    }
  });

  it("la purga de eventos va por lotes y termina con más de un lote", async () => {
    const s = await newSite();
    const siteId = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId)?.id;
    const old = new Date(t.clock.nowDate().getTime() - 400 * 86_400_000);
    for (let i = 0; i < 5001; i++) {
      t.prisma.captchaEvent.rows.push({ id: `viejo-${String(i)}`, siteId, ts: old });
    }
    const spy = vi.spyOn(t.prisma.captchaEvent, "deleteMany");
    const result = await t.app.get(PurgeService).run();
    expect(result.purged && result.counts.captchaEvent).toBe(5001);
    expect(spy.mock.calls.length).toBeGreaterThanOrEqual(2);
  });
});

describe("campo señuelo en login, registro y reset (AUTH_HONEYPOT_FIELD)", () => {
  let on: TestApp;
  let off: TestApp;

  const boot = async (env: Record<string, string>): Promise<TestApp> => {
    const app = await createTestApp({ ...OPEN, ...env });
    await seedWorld(app);
    const tenant = app.prisma.tenant.rows[0];
    if (tenant !== undefined) tenant.settings = { registration: { enabled: true } };
    return app;
  };
  beforeAll(async () => {
    on = await boot({ AUTH_HONEYPOT_FIELD: "website" });
    off = await boot({});
  });
  afterAll(async () => {
    await on.app.close();
    await off.app.close();
  });

  const login = async (t: TestApp, extra: Record<string, unknown>): Promise<number> => {
    const spa = await seedClient(t, {
      tenant: { ...(t.prisma.tenant.rows[0] as { id: string; publicId: string }), slug: "demo" },
      user: t.prisma.user.rows[0] as { id: string; publicId: string },
    });
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const res = await postInteraction(t, id, "login", await csrfFor(t, id), {
      email: EMAIL,
      password: PASSWORD,
      ...extra,
    });
    return res.status;
  };
  const post = (t: TestApp, path: string, body: Record<string, unknown>): request.Test =>
    request(t.app.getHttpServer())
      .post(`/v1/tenants/demo/${path}`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .send(body);

  it("relleno: el login falla como credencial inválida; vacío pasa", async () => {
    expect(await login(on, { website: "http://spam.example.com" })).toBe(401);
    expect(await login(on, { website: "" })).toBe(200);
    expect(await login(on, {})).toBe(200);
  });

  it("relleno: registro y reset responden igual y no hacen nada", async () => {
    const before = on.prisma.user.rows.length;
    const body = { email: "bot@example.com", password: "una frase larga y distinta 2026" };
    await post(on, "register", { ...body, website: "x" }).expect(202);
    expect(on.prisma.user.rows).toHaveLength(before);
    await post(on, "password-reset/request", { email: EMAIL, website: "x" }).expect(202);
    expect(on.prisma.userToken.rows).toHaveLength(0);
    await post(on, "password-reset/confirm", {
      token: "t".repeat(32),
      password: body.password,
      website: "x",
    }).expect(400);
    await post(on, "register", { ...body, website: "" }).expect(202);
    expect(on.prisma.user.rows).toHaveLength(before + 1);
  });

  it("apagado por defecto: el valor no bloquea nada", async () => {
    expect(await login(off, { website: "x" })).toBe(200);
  });
});
