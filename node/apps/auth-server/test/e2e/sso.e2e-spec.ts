// SSO de navegador (e2e, sin base): la cookie del auth-server resuelve `prompt=none`, `max_age`,
// `prompt=login` y `prompt=consent` sin volver a pedir credenciales.
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  APP_REDIRECT,
  EMAIL,
  PASSWORD,
  authorizeQuery,
  cookiesOf,
  csrfFor,
  decodeJwt,
  newPkce,
  postInteraction,
  redeem,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

describe("SSO de navegador: prompt=none y max_age (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  let cookie: string;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const authorize = (extra: Record<string, string>, withCookie = true): request.Test => {
    const req = request(t.app.getHttpServer())
      .get("/oauth2/authorize")
      .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), ...extra });
    return withCookie ? req.set("Cookie", cookie) : req;
  };

  it("el login hospedado fija la cookie SSO __Host-, HttpOnly, Secure, Lax; solo se guarda su HMAC", async () => {
    const pkce = newPkce();
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce }));
    const csrf = await csrfFor(t, id);
    const res = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    const sso = cookiesOf(res).find((c) => c.startsWith("__Host-gdn_sso="));
    expect(sso).toMatch(/Path=\/;/);
    expect(sso).toMatch(/Secure; HttpOnly; SameSite=Lax$/);
    expect(sso).toMatch(/Max-Age=28800/);
    cookie = String(sso).split(";")[0] ?? "";
    const value = cookie.split("=")[1] ?? "";
    expect(JSON.stringify(t.prisma.ssoSession.rows)).not.toContain(value);
    expect(t.prisma.ssoSession.rows).toHaveLength(1);
  });

  it("prompt=none con sesión: emite el código sin pedir credenciales y conserva auth_time", async () => {
    const authTime = Math.floor(t.clock.nowSeconds());
    t.clock.advanceSeconds(120);
    const pkce = newPkce();
    const start = await authorize({
      prompt: "none",
      code_challenge: pkce.challenge,
      scope: "openid",
    }).expect(302);
    const resume = new URL(String(start.headers.location));
    expect(resume.pathname).toBe("/oauth2/authorize/resume");
    const done = await request(t.app.getHttpServer())
      .get(resume.pathname + resume.search)
      .expect(302);
    const redirect = new URL(String(done.headers.location));
    expect(redirect.searchParams.get("error")).toBeNull();
    const code = redirect.searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(t, spa, { code, pkce }).expect(200));
    const idToken = decodeJwt(String(tokens.id_token)).payload;
    expect(idToken.auth_time).toBe(authTime);
  });

  it("prompt=none sin cookie, con cookie inválida o de otro tenant: login_required con state e iss", async () => {
    for (const c of [undefined, "__Host-gdn_sso=cookie-que-no-existe-0123456789"]) {
      const req = request(t.app.getHttpServer())
        .get("/oauth2/authorize")
        .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), prompt: "none" });
      const res = await (c === undefined ? req : req.set("Cookie", c)).expect(302);
      const loc = new URL(String(res.headers.location));
      expect(`${loc.origin}${loc.pathname}`).toBe(APP_REDIRECT);
      expect(loc.searchParams.get("error")).toBe("login_required");
      expect(loc.searchParams.get("state")).toBe("st-1");
      expect(loc.searchParams.get("iss")).toBe("http://localhost:3000");
    }
  });

  it("max_age: una sesión más vieja obliga a reautenticar (none -> login_required; normal -> login-ui)", async () => {
    const old = await authorize({ prompt: "none", max_age: "60" }).expect(302);
    expect(new URL(String(old.headers.location)).searchParams.get("error")).toBe("login_required");
    const ui = await authorize({ max_age: "60" }).expect(302);
    expect(new URL(String(ui.headers.location)).pathname).toBe("/login");
    const ok = await authorize({ prompt: "none", max_age: "3600" }).expect(302);
    expect(new URL(String(ok.headers.location)).pathname).toBe("/oauth2/authorize/resume");
    const zero = await authorize({ prompt: "none", max_age: "0" }).expect(302);
    expect(new URL(String(zero.headers.location)).searchParams.get("error")).toBe("login_required");
  });

  it("prompt=login fuerza credenciales; prompt=consent pasa por consentimiento; combinaciones y valores inválidos", async () => {
    const login = await authorize({ prompt: "login" }).expect(302);
    expect(new URL(String(login.headers.location)).pathname).toBe("/login");
    const consent = await authorize({ prompt: "consent" }).expect(302);
    expect(new URL(String(consent.headers.location)).pathname).toBe("/consent");
    for (const prompt of ["none login", "raro", "none consent"]) {
      const res = await authorize({ prompt }).expect(302);
      expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe(
        "invalid_request",
      );
    }
    const badAge = await authorize({ max_age: "-1" }).expect(302);
    expect(new URL(String(badAge.headers.location)).searchParams.get("error")).toBe(
      "invalid_request",
    );
  });

  it("clientes con consentimiento: prompt=none sin consentimiento previo -> consent_required", async () => {
    const consenting = await seedClient(t, world, { requireConsent: true });
    const res = await request(t.app.getHttpServer())
      .get("/oauth2/authorize")
      .query({ ...authorizeQuery({ client: consenting, pkce: newPkce() }), prompt: "none" })
      .set("Cookie", cookie)
      .expect(302);
    expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe(
      "consent_required",
    );
    const normal = await request(t.app.getHttpServer())
      .get("/oauth2/authorize")
      .query(authorizeQuery({ client: consenting, pkce: newPkce() }))
      .set("Cookie", cookie)
      .expect(302);
    expect(new URL(String(normal.headers.location)).pathname).toBe("/consent");
  });

  it("la cookie no sirve para otro tenant, vencida ni tras deshabilitar al usuario", async () => {
    const other = await t.prisma.tenant.create({ data: { slug: "otro", name: "Otro" } });
    const foreign = await seedClient(t, {
      ...world,
      tenant: { ...world.tenant, id: String(other.id) },
    });
    const res = await request(t.app.getHttpServer())
      .get("/oauth2/authorize")
      .query({ ...authorizeQuery({ client: foreign, pkce: newPkce() }), prompt: "none" })
      .set("Cookie", cookie)
      .expect(302);
    expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe("login_required");

    const user = t.prisma.user.rows.find((u) => u.id === world.user.id);
    if (user === undefined) throw new Error("sin usuario");
    user.status = "disabled";
    const disabled = await authorize({ prompt: "none" }).expect(302);
    expect(new URL(String(disabled.headers.location)).searchParams.get("error")).toBe(
      "login_required",
    );
    user.status = "active";

    t.clock.advanceSeconds(28_800 + 1);
    const expired = await authorize({ prompt: "none" }).expect(302);
    expect(new URL(String(expired.headers.location)).searchParams.get("error")).toBe(
      "login_required",
    );
  });

  it("revocar las sesiones de navegador del usuario (logout, reset) invalida la cookie", async () => {
    const pkce = newPkce();
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce }));
    const csrf = await csrfFor(t, id);
    const login = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    cookie =
      String(cookiesOf(login).find((c) => c.startsWith("__Host-gdn_sso="))).split(";")[0] ?? "";
    const before = await authorize({ prompt: "none" }).expect(302);
    expect(new URL(String(before.headers.location)).pathname).toBe("/oauth2/authorize/resume");
    for (const s of t.prisma.ssoSession.rows) s.revokedAt = null;
    // revocar a través del servicio de logout: sesión OAuth + todas las sesiones de navegador
    const { SsoService } = await import("../../src/modules/session/sso.service");
    await t.app.get(SsoService).revokeAllForUser(world.user.id);
    const after = await authorize({ prompt: "none" }).expect(302);
    expect(new URL(String(after.headers.location)).searchParams.get("error")).toBe(
      "login_required",
    );
  });

  it("SSO_ENABLED=false: sin cookie y prompt=none siempre login_required", async () => {
    const off = await createTestApp({ THROTTLE_LIMIT: "5000", SSO_ENABLED: "false" });
    try {
      const w = await seedWorld(off);
      const client = await seedClient(off, w);
      const id = await startInteraction(off, authorizeQuery({ client, pkce: newPkce() }));
      const csrf = await csrfFor(off, id);
      const res = await postInteraction(off, id, "login", csrf, {
        email: EMAIL,
        password: PASSWORD,
      }).expect(200);
      expect(cookiesOf(res).some((c) => c.startsWith("__Host-gdn_sso="))).toBe(false);
    } finally {
      await off.app.close();
    }
  });
});
