// Captcha: gateway con failover (proveedor simulado), script y frame, rate limit propio,
// administración con métricas y CaptchaGuard en login, registro y reset. Sin servicios reales: el
// proveedor externo se simula sobre `OutboundService.request`.
import { type MockInstance, vi } from "vitest";
import request from "supertest";
import { OutboundError, OutboundService } from "../../src/modules/outbound/outbound.service";
import { createTestApp, type TestApp } from "../support/app";
import {
  issue,
  obtainToken,
  redeemTicket,
  seedSite,
  siteverify,
  solve,
  type SiteSeed,
} from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";
import {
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

const OPEN = { THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" };
const PROVIDER_SECRET = "secreta-del-proveedor-falsa";

describe("captcha: gateway con failover (proveedor simulado)", () => {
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

  const gatewaySite = (slug: string, failover: boolean): Promise<SiteSeed> =>
    seedSite(t, slug, {
      gatewaySecret: PROVIDER_SECRET,
      config: {
        ladder: [{ minScore: 0, kind: "gateway" }],
        gateway: { provider: "turnstile", siteKey: "0xPUBLICA", failover },
      },
    });

  const providerAnswers = (body: string): MockInstance =>
    vi
      .spyOn(t.app.get(OutboundService), "request")
      .mockResolvedValue({ status: 200, headers: new Headers(), body: Buffer.from(body) });

  const providerDown = (code: "TIMEOUT" | "NETWORK" | "CIRCUIT_OPEN"): MockInstance =>
    vi.spyOn(t.app.get(OutboundService), "request").mockRejectedValue(new OutboundError(code));

  it("el proveedor acepta: se emite el ticket y el token", async () => {
    const s = await gatewaySite("gw-ok", false);
    const spy = providerAnswers('{"success":true,"hostname":"app.example.org"}');
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    expect(issued.kind).toBe("gateway");
    expect(issued.params).toMatchObject({ provider: "turnstile", siteKey: "0xPUBLICA" });
    const res = bodyOf(
      await solve(t, s.siteKey, String(issued.challenge), { token: "tok-del-widget" }).expect(200),
    );
    expect(res.success).toBe(true);
    const [url, init] = spy.mock.calls[0] as [string, { body: string }];
    expect(url).toContain("challenges.cloudflare.com");
    expect(init.body).toContain(`secret=${PROVIDER_SECRET}`);
    expect(init.body).toContain("response=tok-del-widget");
    const ticket = String(res.ticket);
    await redeemTicket(t, s.siteKey, ticket).expect(200);
  });

  it("el proveedor rechaza: no hay ticket ni failover", async () => {
    const s = await gatewaySite("gw-rechaza", true);
    providerAnswers('{"success":false}');
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    const res = bodyOf(
      await solve(t, s.siteKey, String(issued.challenge), { token: "malo" }).expect(200),
    );
    expect(res).toEqual({ success: false });
  });

  it.each(["TIMEOUT", "NETWORK", "CIRCUIT_OPEN"] as const)(
    "proveedor caído (%s) y failover permitido: cae al motor local, que también se verifica",
    async (code) => {
      const s = await gatewaySite(`gw-failover-${code.toLowerCase()}`, true);
      providerDown(code);
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      const res = bodyOf(
        await solve(t, s.siteKey, String(issued.challenge), { token: "x" }).expect(200),
      );
      expect(res.success).toBe(false);
      const next = res.next as JsonObject;
      expect(["pow", "arithmetic"]).toContain(next.kind);
      // El desafío local de respaldo se resuelve como cualquier otro (aquí un pow).
      if (next.kind === "pow") {
        const solved = bodyOf(
          await solve(t, s.siteKey, String(next.challenge), { nonce: "x" }).expect(200),
        );
        expect(solved.success).toBe(false); // un nonce inválido no pasa: verificación real
      }
    },
  );

  it("proveedor caído y failover NO permitido: rechaza (fallo cerrado)", async () => {
    const s = await gatewaySite("gw-sin-failover", false);
    providerDown("NETWORK");
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    const res = bodyOf(
      await solve(t, s.siteKey, String(issued.challenge), { token: "x" }).expect(200),
    );
    expect(res).toEqual({ success: false });
  });

  it("un 5xx o una respuesta ilegible del proveedor cuenta como caído", async () => {
    const s = await gatewaySite("gw-ilegible", true);
    providerAnswers("<html>no es json</html>");
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    const res = bodyOf(
      await solve(t, s.siteKey, String(issued.challenge), { token: "x" }).expect(200),
    );
    expect(res.next).toBeDefined();
  });

  it("la secreta del proveedor se guarda cifrada y no se devuelve", async () => {
    const s = await gatewaySite("gw-cifrada", true);
    const row = await t.prisma.captchaSite.findFirst({ where: { publicId: s.siteId } });
    expect(String(row?.gatewaySecret)).toMatch(/^gee1\./);
    expect(JSON.stringify(row)).not.toContain(PROVIDER_SECRET);
    const view = bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}`).expect(200));
    expect(JSON.stringify(view)).not.toContain(PROVIDER_SECRET);
    expect(view.hasGatewaySecret).toBe(true);
  });
});

describe("captcha: script, frame y rate limit", () => {
  it("api.js se sirve con CORP cross-origin y el frame fija frame-ancestors con los hostnames del sitio", async () => {
    const t = await createTestApp({ ...OPEN });
    try {
      const s = await seedSite(t, "assets");
      const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());
      const js = await http().get("/captcha/v1/api.js").expect(200);
      expect(js.headers["content-type"]).toContain("application/javascript");
      expect(js.headers["cross-origin-resource-policy"]).toBe("cross-origin");
      expect(js.text).toContain("guardianCaptcha");

      const frame = await http()
        .get("/captcha/v1/frame")
        .query({ sitekey: s.siteKey, origin: "https://app.example.org", action: "login" })
        .expect(200);
      const csp = String(frame.headers["content-security-policy"]);
      expect(csp).toContain("frame-ancestors https://app.example.org https://*.example.net");
      expect(csp).not.toMatch(/frame-ancestors[^;]*(^|\s)\*(\s|;|$)/);
      expect(csp).toContain("worker-src blob:");
      expect(frame.headers["x-frame-options"]).toBeUndefined();
      expect(frame.headers["cross-origin-resource-policy"]).toBe("cross-origin");
      expect(frame.text).toContain('data-parent-origin="https://app.example.org"');

      for (const origin of ["https://evil.example.com", "http://app.example.org", "javascript:1"]) {
        await http().get("/captcha/v1/frame").query({ sitekey: s.siteKey, origin }).expect(404);
      }
    } finally {
      await t.app.close();
    }
  });

  it("issue, redeem y siteverify tienen rate limit propio por IP", async () => {
    const t = await createTestApp({
      ...OPEN,
      CAPTCHA_ISSUE_RATE_LIMIT: "2",
      CAPTCHA_REDEEM_RATE_LIMIT: "1",
      CAPTCHA_SITEVERIFY_RATE_LIMIT: "2",
    });
    try {
      const s = await seedSite(t, "limite");
      await issue(t, s.siteKey).expect(200);
      await issue(t, s.siteKey).expect(200);
      await issue(t, s.siteKey).expect(429);
      await redeemTicket(t, s.siteKey, "gtk1.x.y").expect(403);
      await redeemTicket(t, s.siteKey, "gtk1.x.y").expect(429);
      await siteverify(t, { secret: s.secret, response: "x" }).expect(200);
      await siteverify(t, { secret: s.secret, response: "x" }).expect(200);
      await siteverify(t, { secret: s.secret, response: "x" }).expect(429);
    } finally {
      await t.app.close();
    }
  });
});

describe("captcha: administración y métricas", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("registra métricas por hora, valida la configuración y aísla por tenant (404)", async () => {
    const s = await seedSite(t, "admin");
    const token = await obtainToken(t, s.siteKey);
    await siteverify(t, { secret: s.secret, response: token }).expect(200);
    const res = await s.admin.get(`${s.basePath}/${s.siteId}/metrics`).expect(200);
    const metrics = res.body as JsonObject[];
    expect(metrics).toHaveLength(1);
    expect(metrics[0]).toMatchObject({ issued: 1, solved: 1, failed: 0, redeemed: 1 });

    const create = (body: Record<string, unknown>): request.Test =>
      s.admin.post(s.basePath, { name: "otro", allowedHosts: ["ok.example.org"], ...body });
    await create({ allowedHosts: ["*"] }).expect(400);
    await create({ allowedHosts: ["*.com"] }).expect(400);
    await create({ config: { ladder: [{ minScore: 10, kind: "pow" }] } }).expect(400);
    await create({ config: { ladder: [{ minScore: 0, kind: "gateway" }] } }).expect(400);
    await create({ config: { riddles: [{ id: "r", prompts: {}, answers: [] }] } }).expect(400);
    await create({ extra: true }).expect(400);

    const other = await seedSite(t, "admin-otro");
    await other.admin
      .get(`/v1/admin/tenants/${s.world.tenant.publicId}/captcha-sites/${s.siteId}`)
      .expect(404);
    await other.admin.get(`${other.basePath}/${s.siteId}`).expect(404);
    await s.admin.delete(`${s.basePath}/${s.siteId}`).expect(204);
    await issue(t, s.siteKey).expect(404);
  });

  it("el nombre repetido en el tenant es 409", async () => {
    const s = await seedSite(t, "dup");
    await s.admin
      .post(s.basePath, { name: "principal", allowedHosts: ["a.example.org"] })
      .expect(409);
  });
});

describe("captcha: CaptchaGuard en login, registro y reset", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("con política activa exige token válido, de la acción correcta y de un solo uso", async () => {
    const world = await seedWorld(t);
    const tenantRow = t.prisma.tenant.rows[0];
    if (tenantRow === undefined) throw new Error("sin tenant");
    tenantRow.settings = { registration: { enabled: true } };
    await t.prisma.captchaSite.create({
      data: {
        tenantId: world.tenant.id,
        name: "ui",
        siteKey: "gck_ui_test",
        secretHash: "x",
        masterKeyVersion: 1,
        // `localhost`: host de la login-ui de los tests (resguardo del login propio).
        allowedHosts: ["app.example.org", "localhost"],
        config: { enforcedActions: ["login", "register", "reset"] },
      },
    });
    const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

    const policy = bodyOf(await http().get("/v1/tenants/demo/captcha").expect(200));
    const entry = { siteKey: "gck_ui_test" };
    expect(policy).toEqual({ actions: { login: entry, register: entry, reset: entry } });

    let n = 0;
    const register = (token?: string): request.Test => {
      n += 1;
      const req = http().post("/v1/tenants/demo/register").set("Origin", LOGIN_UI_ORIGIN);
      return (token === undefined ? req : req.set("X-Captcha-Token", token)).send({
        email: `u${String(n)}@example.com`,
        password: "una frase larga y distinta 2026",
      });
    };
    await register().expect(403);
    await register("gct1.basura.basura").expect(403);
    const good = await obtainToken(t, "gck_ui_test", { action: "register" });
    await register(good).expect(202);
    await register(good).expect(403); // reuso
    const loginToken = await obtainToken(t, "gck_ui_test", { action: "login" });
    await register(loginToken).expect(403); // token de otra acción

    const reset = (token?: string): request.Test => {
      const req = http()
        .post("/v1/tenants/demo/password-reset/request")
        .set("Origin", LOGIN_UI_ORIGIN);
      return (token === undefined ? req : req.set("X-Captcha-Token", token)).send({
        email: "ana@example.com",
      });
    };
    await reset().expect(403);
    await reset(await obtainToken(t, "gck_ui_test", { action: "reset" })).expect(202);

    const spa = await seedClient(t, world);
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const csrf = await csrfFor(t, id);
    const login = (token?: string): request.Test => {
      const req = postInteraction(t, id, "login", csrf, {
        email: "ana@example.com",
        password: PASSWORD,
      });
      return token === undefined ? req : req.set("X-Captcha-Token", token);
    };
    await login().expect(403);
    await login(await obtainToken(t, "gck_ui_test", { action: "login" })).expect(200);
  });

  it("un tenant sin política no pide captcha y uno inexistente responde 404 en la política", async () => {
    await request(t.app.getHttpServer()).get("/v1/tenants/no-existe/captcha").expect(404);
    const s = await seedSite(t, "sin-politica");
    const slug = String(s.world.tenant.slug);
    const policy = bodyOf(
      await request(t.app.getHttpServer()).get(`/v1/tenants/${slug}/captcha`).expect(200),
    );
    expect(policy).toEqual({ actions: {} });
  });
});

describe("captcha: orden de guards (CSRF y Origin antes del captcha)", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("CSRF y Origin se validan ANTES del captcha: un rechazo previo no quema el token", async () => {
    const world = await seedWorld(t);
    const tenantRow = t.prisma.tenant.rows[0];
    if (tenantRow === undefined) throw new Error("sin tenant");
    tenantRow.settings = { registration: { enabled: true } };
    await t.prisma.captchaSite.create({
      data: {
        tenantId: world.tenant.id,
        name: "orden",
        siteKey: "gck_orden_test",
        secretHash: "x",
        masterKeyVersion: 1,
        // `localhost`: host de la login-ui de los tests (resguardo del login propio).
        allowedHosts: ["app.example.org", "localhost"],
        config: { enforcedActions: ["login", "register", "reset"] },
      },
    });
    const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

    // Registro: Origin ajeno -> 403 sin consumir; el mismo token con Origin válido -> 202.
    const reg = await obtainToken(t, "gck_orden_test", { action: "register" });
    const register = (origin: string): request.Test =>
      http()
        .post("/v1/tenants/demo/register")
        .set("Origin", origin)
        .set("X-Captcha-Token", reg)
        .send({ email: "orden@example.com", password: "una frase larga y distinta 2026" });
    await register("https://evil.example.net").expect(403);
    await register(LOGIN_UI_ORIGIN).expect(202);
    await register(LOGIN_UI_ORIGIN).expect(403); // ahora sí: reuso del token ya canjeado

    // Reset: igual.
    const rst = await obtainToken(t, "gck_orden_test", { action: "reset" });
    const reset = (origin: string): request.Test =>
      http()
        .post("/v1/tenants/demo/password-reset/request")
        .set("Origin", origin)
        .set("X-Captcha-Token", rst)
        .send({ email: "ana@example.com" });
    await reset("https://evil.example.net").expect(403);
    await reset(LOGIN_UI_ORIGIN).expect(202);

    // Login: CSRF vencido/ajeno -> 403 sin consumir; el mismo token con el CSRF bueno -> 200.
    const spa = await seedClient(t, world);
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const good = await csrfFor(t, id);
    const token = await obtainToken(t, "gck_orden_test", { action: "login" });
    const login = (csrf: string): request.Test =>
      postInteraction(t, id, "login", csrf, { email: "ana@example.com", password: PASSWORD }).set(
        "X-Captcha-Token",
        token,
      );
    await login("csrf.invalido").expect(403);
    await login(good).expect(200);
  });
});
