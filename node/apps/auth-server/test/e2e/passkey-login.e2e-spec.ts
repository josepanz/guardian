// Passkey como primer factor (e2e, sin base): login sin contraseña con un autenticador virtual,
// habilitado por tenant (`settings.auth.passkeyLogin`). Prueba el flag, el challenge de un solo uso,
// el rechazo de credenciales ajenas o desconocidas, el tope de intentos y que la sesión lleve
// `amr` hwk + mfa (acr de resistente a phishing).
import request from "supertest";
import { api, tokenFor, type Row } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  LOGIN_UI_ORIGIN,
  authorizeQuery,
  csrfFor,
  decodeJwt,
  newPkce,
  redeem,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";
import { ACR_PHISHING_RESISTANT } from "../../src/modules/mfa/acr";
import { VirtualAuthenticator } from "../support/virtual-authenticator";

const asRow = (r: Record<string, unknown>): Row => r as unknown as Row;

describe("passkey como primer factor (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  let tenantRow: Row;
  let userRow: Row;
  let authenticator: VirtualAuthenticator;

  const server = () => t.app.getHttpServer();
  const setSettings = (settings: Record<string, unknown> | null): void => {
    const row = t.prisma.tenant.rows.find((r) => r.id === world.tenant.id);
    if (row !== undefined) row.settings = settings;
  };

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "1000" });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
    tenantRow = asRow({ ...world.tenant });
    userRow = asRow({ ...world.user });
    const rp = t.config.mfa.webauthn;
    authenticator = new VirtualAuthenticator(rp.rpId, [...rp.origins][0] ?? "");
    // La passkey se enrola desde "Mi cuenta" (autoservicio), como en producción.
    const me = api(
      t,
      await tokenFor(t, userRow, tenantRow, { audience: t.config.selfApi.audience }),
    );
    const options = bodyOf(await me.post("/v1/me/factors/webauthn/options").expect(200));
    await me
      .post("/v1/me/factors/webauthn/verify", {
        response: authenticator.register({ challenge: String(options.challenge) }),
        label: "Mi llave",
      })
      .expect(200);
    setSettings({ auth: { passkeyLogin: true } });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const start = async () => {
    const pkce = newPkce();
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce }));
    return { id, pkce, csrf: await csrfFor(t, id) };
  };
  const post = (
    ctx: { id: string; csrf: string },
    path: string,
    body: Record<string, unknown> = {},
  ) =>
    request(server())
      .post(`/v1/interactions/${ctx.id}/passkey/${path}`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .set("X-CSRF-Token", ctx.csrf)
      .send(body);

  it("la pantalla anuncia passkeyLogin solo si el tenant lo habilita", async () => {
    const ctx = await start();
    const view = bodyOf(await request(server()).get(`/v1/interactions/${ctx.id}`).expect(200));
    expect(view.passkeyLogin).toBe(true);
    setSettings(null);
    const off = bodyOf(await request(server()).get(`/v1/interactions/${ctx.id}`).expect(200));
    expect(off.passkeyLogin).toBe(false);
    setSettings({ auth: { passkeyLogin: true } });
  });

  it("login sin contraseña: opciones descubribles, aserción, sesión SSO y tokens con acr 3", async () => {
    const ctx = await start();
    const options = bodyOf(await post(ctx, "options").expect(200));
    expect(options.allowCredentials ?? []).toEqual([]); // descubrible: no revela quién tiene credenciales
    expect(options.userVerification).toBe("required");
    const res = await post(ctx, "verify", {
      response: authenticator.authenticate({ challenge: String(options.challenge) }),
    }).expect(200);
    expect(String(res.headers["set-cookie"])).toContain("__Host-gdn_sso=");
    const next = bodyOf(res);
    expect(next.next).toBe("resume");
    const resume = new URL(String(next.resumeUrl));
    const done = await request(server())
      .get(resume.pathname + resume.search)
      .expect(302);
    const code = new URL(String(done.headers.location)).searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(t, spa, { code, pkce: ctx.pkce }).expect(200));
    const access = decodeJwt(String(tokens.access_token)).payload;
    expect(access.amr).toEqual(["hwk", "mfa"]);
    expect(access.acr).toBe(ACR_PHISHING_RESISTANT);
    expect(access.sub).toBe(userRow.publicId);
  });

  it("el challenge es de un solo uso: repetir la misma aserción falla (401)", async () => {
    const ctx = await start();
    const options = bodyOf(await post(ctx, "options").expect(200));
    const assertion = authenticator.authenticate({ challenge: String(options.challenge) });
    await post(ctx, "verify", { response: assertion }).expect(200);
    const again = await start();
    await post(again, "options").expect(200);
    await post(again, "verify", { response: assertion }).expect(401);
  });

  it("sin pedir opciones antes, un challenge vencido o uno ajeno: 401 genérico", async () => {
    const noOptions = await start();
    await post(noOptions, "verify", {
      response: authenticator.authenticate({ challenge: "ajeno" }),
    }).expect(401);
    const late = await start();
    const options = bodyOf(await post(late, "options").expect(200));
    t.clock.advanceSeconds(301);
    await post(late, "verify", {
      response: authenticator.authenticate({ challenge: String(options.challenge) }),
    }).expect(401);
  });

  it("una credencial desconocida no entra y se cierra tras 5 intentos fallidos", async () => {
    const stranger = new VirtualAuthenticator(t.config.mfa.webauthn.rpId, LOGIN_UI_ORIGIN);
    const ctx = await start();
    for (let i = 0; i < 5; i++) {
      const options = bodyOf(await post(ctx, "options").expect(200));
      await post(ctx, "verify", {
        response: stranger.authenticate({ challenge: String(options.challenge) }),
      }).expect(401);
    }
    await post(ctx, "options").expect(404); // la interacción ya se cerró
  });

  it("con el flag apagado o con un usuario suspendido o bloqueado: no hay login", async () => {
    setSettings(null);
    const off = await start();
    await post(off, "options").expect(404);
    await post(off, "verify", { response: {} }).expect(404);
    setSettings({ auth: { passkeyLogin: true } });

    const user = t.prisma.user.rows.find((u) => u.id === world.user.id);
    for (const patch of [
      { status: "suspended" },
      { lockedUntil: new Date(t.clock.nowDate().getTime() + 600_000) },
    ]) {
      const saved = { status: user?.status, lockedUntil: user?.lockedUntil ?? null };
      Object.assign(user ?? {}, patch);
      const ctx = await start();
      const options = bodyOf(await post(ctx, "options").expect(200));
      await post(ctx, "verify", {
        response: authenticator.authenticate({ challenge: String(options.challenge) }),
      }).expect(401);
      Object.assign(user ?? {}, saved);
    }
  });

  it("si la política del tenant no admite WebAuthn, la passkey no sirve como primer factor", async () => {
    setSettings({ auth: { passkeyLogin: true }, mfa: { allowedFactors: ["totp"] } });
    const ctx = await start();
    const options = bodyOf(await post(ctx, "options").expect(200));
    await post(ctx, "verify", {
      response: authenticator.authenticate({ challenge: String(options.challenge) }),
    }).expect(401);
    setSettings({ auth: { passkeyLogin: true } });
  });

  it("exige CSRF y Origin como el resto de la interacción (403)", async () => {
    const ctx = await start();
    await request(server()).post(`/v1/interactions/${ctx.id}/passkey/options`).send({}).expect(403);
    await request(server())
      .post(`/v1/interactions/${ctx.id}/passkey/options`)
      .set("Origin", "https://evil.example.org")
      .set("X-CSRF-Token", ctx.csrf)
      .send({})
      .expect(403);
  });
});
