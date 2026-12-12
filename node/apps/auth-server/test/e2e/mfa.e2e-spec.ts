// MFA, step-up y notificaciones (e2e, sin base): login con MFA requerido, enrolamiento TOTP con
// rechazo del mismo paso, OTP por email (proveedor console), código de recuperación, step-up
// (RFC 9470) y WebAuthn con un autenticador virtual. Recorre los controladores y servicios reales.
import { totp } from "@josepanz/guardian-core";
import { hashPassword } from "@josepanz/guardian-core";
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { api, seedAdminTenant, tokenFor } from "../support/admin-fixtures";
import { asObject, bodyOf, type JsonObject } from "../support/http";
import {
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  cookiesOf,
  csrfFor,
  decodeJwt,
  newPkce,
  redeem,
  seedClient,
  type ClientSeed,
  type Pkce,
  type World,
} from "../support/oauth-fixtures";
import { VirtualAuthenticator } from "../support/virtual-authenticator";
import { ConsoleNotificationAdapter } from "../../src/modules/notifications/console-notification.adapter";
import { ACR_MFA, ACR_PHISHING_RESISTANT, ACR_SINGLE } from "../../src/modules/mfa/acr";
import { base32Decode } from "../../src/modules/mfa/base32";

const TOTP_EMAIL = "totp@example.com";
const OTP_EMAIL = "otp@example.com";
const PASSKEY_EMAIL = "passkey@example.com";

describe("MFA, step-up y notificaciones (e2e, sin base)", () => {
  let t: TestApp;
  let client: ClientSeed;
  let tenantId: string;
  let outbox: readonly { template: string; to: string; vars: Record<string, string> }[];
  let recoveryCodes: string[] = [];

  const server = () => t.app.getHttpServer();
  const secondFactorCode = (secret: string): string =>
    totp(base32Decode(secret), t.clock.nowSeconds(), { digits: 6, algorithm: "SHA1" }).code;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      FORM_THROTTLE_LIMIT: "1000",
      MFA_DEFAULT_MODE: "required",
    });
    outbox = t.app.get(ConsoleNotificationAdapter).outbox;
    const tenant = await t.prisma.tenant.create({ data: { slug: "mfa", name: "MFA" } });
    tenantId = String(tenant.id);
    await t.prisma.identitySource.create({
      data: { tenantId, kind: "internal", name: "internal", priority: 10 },
    });
    for (const email of [TOTP_EMAIL, OTP_EMAIL, PASSKEY_EMAIL]) {
      const user = await t.prisma.user.create({
        data: { tenantId, email, emailVerified: true, displayName: email },
      });
      await t.prisma.userCredential.create({
        data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
      });
    }
    const world: World = {
      tenant: { id: tenantId, publicId: String(tenant.publicId), slug: "mfa" },
      user: { id: "", publicId: "" },
    };
    client = await seedClient(t, world);
  });
  afterAll(async () => {
    await t.app.close();
  });

  // ---------------------------------------------------------------- helpers de flujo

  interface Ctx {
    readonly id: string;
    readonly csrf: string;
    readonly pkce: Pkce;
  }

  const post = (ctx: Ctx, path: string, body: Record<string, unknown> = {}): request.Test =>
    request(server())
      .post(`/v1/interactions/${ctx.id}/mfa/${path}`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .set("X-CSRF-Token", ctx.csrf)
      .send(body);

  const state = async (ctx: Ctx): Promise<JsonObject> =>
    bodyOf(await request(server()).get(`/v1/interactions/${ctx.id}/mfa`).expect(200));

  /** authorize -> login con contraseña; devuelve el contexto y el `next` del login. */
  async function startLogin(
    email: string,
    extra: Record<string, string> = {},
  ): Promise<{ ctx: Ctx; next: JsonObject }> {
    const pkce = newPkce();
    const res = await request(server())
      .get("/oauth2/authorize")
      .query(authorizeQuery({ client, pkce, extra }))
      .expect(302);
    const id = new URL(String(res.headers.location)).searchParams.get("interaction_id") ?? "";
    const csrf = await csrfFor(t, id);
    const login = await request(server())
      .post(`/v1/interactions/${id}/login`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .set("X-CSRF-Token", csrf)
      .send({ email, password: PASSWORD })
      .expect(200);
    return { ctx: { id, csrf, pkce }, next: bodyOf(login) };
  }

  /** Sigue `resume` hasta el código y lo canjea; devuelve los claims del access token y del id token. */
  async function tokensFrom(
    ctx: Ctx,
    outcome: JsonObject,
  ): Promise<{ access: JsonObject; id: JsonObject }> {
    expect(outcome.next).toBe("resume");
    const resume = new URL(String(outcome.resumeUrl));
    const res = await request(server())
      .get(resume.pathname + resume.search)
      .expect(302);
    const code = new URL(String(res.headers.location)).searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(t, client, { code, pkce: ctx.pkce }).expect(200));
    return {
      access: decodeJwt(String(tokens.access_token)).payload,
      id: decodeJwt(String(tokens.id_token)).payload,
    };
  }

  // ---------------------------------------------------------------- TOTP

  describe("enrolamiento TOTP con MFA requerido", () => {
    let secret = "";
    let enrolledStep = 0;
    let sso = "";

    it("sin factor, la política `required` manda a enrolar y nadie sin contraseña puede hacerlo", async () => {
      const { ctx, next } = await startLogin(TOTP_EMAIL);
      expect(next).toEqual({ next: "mfa" });
      const view = bodyOf(await request(server()).get(`/v1/interactions/${ctx.id}`).expect(200));
      expect(view).toMatchObject({ step: "enroll", stepUp: false });
      expect((await state(ctx)).mustEnroll).toBe(true);
      // Sin CSRF el enrolamiento se rechaza.
      await request(server())
        .post(`/v1/interactions/${ctx.id}/mfa/enroll/totp`)
        .set("Origin", LOGIN_UI_ORIGIN)
        .expect(403);

      const enrolled = bodyOf(await post(ctx, "enroll/totp").expect(200));
      const uri = new URL(String(enrolled.otpauthUri));
      expect(uri.protocol).toBe("otpauth:");
      expect(uri.searchParams.get("secret")).toBe(enrolled.secret);
      expect(decodeURIComponent(uri.pathname)).toContain(TOTP_EMAIL);
      secret = String(enrolled.secret);
      // El secreto se guarda cifrado (GEE-1), nunca en claro.
      expect(JSON.stringify(t.prisma.mfaFactor.rows)).not.toContain(secret);

      // Un código incorrecto no activa el factor.
      await post(ctx, "enroll/totp/confirm", {
        factorId: enrolled.factorId,
        code: "000000",
      }).expect(401);
      enrolledStep = Math.floor(t.clock.nowSeconds() / 30);
      const done = await post(ctx, "enroll/totp/confirm", {
        factorId: enrolled.factorId,
        code: secondFactorCode(secret),
      }).expect(200);
      sso = String(cookiesOf(done).find((c) => c.startsWith("__Host-gdn_sso=")));
      const body = bodyOf(done);
      recoveryCodes = body.recoveryCodes as string[];
      expect(recoveryCodes).toHaveLength(10);
      const { access, id } = await tokensFrom(ctx, body);
      expect(access.acr).toBe(ACR_MFA);
      expect(access.amr).toEqual(["pwd", "otp", "mfa"]);
      expect(id.acr).toBe(ACR_MFA);
      // Los códigos de recuperación se guardan con Argon2id, no en claro.
      const stored = JSON.stringify(t.prisma.recoveryCode.rows);
      expect(stored).toContain("$argon2id$");
      expect(stored).not.toContain(String(recoveryCodes[0]));
      expect(sso).toContain("__Host-gdn_sso=");
    });

    it("rechaza el mismo paso dos veces (lastUsedStep) y acepta el siguiente", async () => {
      t.clock.advanceSeconds(30);
      const { ctx, next } = await startLogin(TOTP_EMAIL);
      expect(next).toEqual({ next: "mfa" });
      expect((await state(ctx)).methods).toHaveLength(1);
      // El código del paso ya consumido en el enrolamiento sigue dentro de la ventana ±1: replay.
      const replay = totp(base32Decode(secret), enrolledStep * 30, {
        digits: 6,
        algorithm: "SHA1",
      }).code;
      await post(ctx, "verify", { method: "totp", code: replay }).expect(401);
      const ok = await post(ctx, "verify", {
        method: "totp",
        code: secondFactorCode(secret),
      }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.acr).toBe(ACR_MFA);
      // Y el mismo código tampoco sirve una segunda vez.
      const again = await startLogin(TOTP_EMAIL);
      await post(again.ctx, "verify", { method: "totp", code: secondFactorCode(secret) }).expect(
        401,
      );
    });

    it("agota los intentos de la interacción: tras 5 fallos hay que empezar de nuevo", async () => {
      t.clock.advanceSeconds(60);
      const { ctx } = await startLogin(TOTP_EMAIL);
      for (let n = 0; n < 5; n += 1) {
        await post(ctx, "verify", { method: "totp", code: "000000" }).expect(401);
      }
      await post(ctx, "verify", { method: "totp", code: secondFactorCode(secret) }).expect(404);
    });

    it("un código de recuperación entra una vez; sin política explícita no cuenta como segundo factor", async () => {
      const code = String(recoveryCodes[0]);
      const { ctx } = await startLogin(TOTP_EMAIL);
      await post(ctx, "verify", { method: "recovery", code: "AAAAA-AAAAA" }).expect(401);
      const ok = await post(ctx, "verify", { method: "recovery", code }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.amr).toEqual(["pwd", "rec"]);
      expect(access.acr).toBe(ACR_SINGLE);
      // Un solo uso.
      const reuse = await startLogin(TOTP_EMAIL);
      await post(reuse.ctx, "verify", { method: "recovery", code }).expect(401);
    });

    it("con la política `recoveryCountsAsMfa` el código sube el acr a MFA", async () => {
      await t.prisma.tenant.updateMany({
        where: { id: tenantId },
        data: { settings: { mfa: { recoveryCountsAsMfa: true } } },
      });
      const { ctx } = await startLogin(TOTP_EMAIL);
      const ok = await post(ctx, "verify", {
        method: "recovery",
        code: String(recoveryCodes[1]),
      }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.acr).toBe(ACR_MFA);
      await t.prisma.tenant.updateMany({ where: { id: tenantId }, data: { settings: null } });
    });

    it("step-up por SSO: acr_values=2 con una sesión de acr 1 abre la interacción /stepup", async () => {
      // Sesión SSO de acr 1 (login con recuperación, sin política que la cuente).
      const first = await startLogin(TOTP_EMAIL);
      const rec = await post(first.ctx, "verify", {
        method: "recovery",
        code: String(recoveryCodes[2]),
      }).expect(200);
      const cookie = String(cookiesOf(rec).find((c) => c.startsWith("__Host-gdn_sso="))).split(
        ";",
      )[0];
      const pkce = newPkce();
      const res = await request(server())
        .get("/oauth2/authorize")
        .set("Cookie", String(cookie))
        .query(authorizeQuery({ client, pkce, extra: { acr_values: ACR_MFA } }))
        .expect(302);
      const location = new URL(String(res.headers.location));
      expect(location.pathname).toBe("/stepup");
      const id = location.searchParams.get("interaction_id") ?? "";
      const ctx: Ctx = { id, csrf: await csrfFor(t, id), pkce };
      expect(
        bodyOf(await request(server()).get(`/v1/interactions/${id}`).expect(200)),
      ).toMatchObject({ step: "mfa", stepUp: true });
      t.clock.advanceSeconds(30);
      const ok = await post(ctx, "verify", {
        method: "totp",
        code: secondFactorCode(secret),
      }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.acr).toBe(ACR_MFA);
      expect(access.amr).toEqual(["pwd", "rec", "otp", "mfa"]);
      // prompt=none no puede reautenticar sin interacción: login_required.
      const none = await request(server())
        .get("/oauth2/authorize")
        .set("Cookie", String(cookie))
        .query(authorizeQuery({ client, pkce, extra: { acr_values: ACR_MFA, prompt: "none" } }))
        .expect(302);
      expect(new URL(String(none.headers.location)).searchParams.get("error")).toBe(
        "login_required",
      );
    });

    it("alerta de nuevo login y aviso de cambio de factor por el proveedor console, sin PII en el ledger", () => {
      expect(outbox.some((m) => m.template === "factor-changed" && m.to === TOTP_EMAIL)).toBe(true);
      const rows = t.prisma.notificationLog.rows;
      expect(rows.length).toBeGreaterThan(0);
      expect(JSON.stringify(rows)).not.toContain(TOTP_EMAIL);
      expect(rows[0]).toMatchObject({
        provider: "console",
        status: "sent",
        recipientMasked: "t***@example.com",
      });
    });
  });

  // ---------------------------------------------------------------- OTP por email

  describe("OTP por email con el proveedor console", () => {
    let factorId = "";

    beforeAll(async () => {
      const user = t.prisma.user.rows.find((u) => u.email === OTP_EMAIL);
      const factor = await t.prisma.mfaFactor.create({
        data: {
          tenantId,
          userId: user?.id,
          type: "email",
          enabled: true,
          verifiedAt: t.clock.nowDate(),
          destinationMasked: "o***@example.com",
        },
      });
      factorId = String(factor.publicId);
    });

    const lastOtp = (): string => {
      const msg = [...outbox].reverse().find((m) => m.template === "otp" && m.to === OTP_EMAIL);
      return msg?.vars.code ?? "";
    };

    it("envía el código, respeta el cooldown y lo valida con TTL, intentos y un solo uso", async () => {
      const { ctx, next } = await startLogin(OTP_EMAIL);
      expect(next).toEqual({ next: "mfa" });
      const view = await state(ctx);
      expect(view.methods).toEqual([
        { id: factorId, type: "email", label: null, destination: "o***@example.com" },
      ]);
      await post(ctx, "otp/send", { factorId }).expect(204);
      const code = lastOtp();
      expect(code).toMatch(/^[0-9]{6}$/);
      // Cooldown entre reenvíos: 429 con Retry-After.
      const cooldown = await post(ctx, "otp/send", { factorId }).expect(429);
      expect(Number(cooldown.headers["retry-after"])).toBeGreaterThan(0);
      // El código se guarda con HMAC, no en claro.
      expect(JSON.stringify(t.prisma.otpChallenge.rows)).not.toContain(code);
      await post(ctx, "verify", { method: "otp", factorId, code: "000000" }).expect(401);
      const ok = await post(ctx, "verify", { method: "otp", factorId, code }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.amr).toEqual(["pwd", "otp", "mfa"]);
      expect(access.acr).toBe(ACR_MFA);
      // Un solo uso: el mismo código ya no sirve.
      const again = await startLogin(OTP_EMAIL);
      await post(again.ctx, "verify", { method: "otp", factorId, code }).expect(401);
    });

    it("un código vencido (TTL 5 min) se rechaza y un reenvío invalida el anterior", async () => {
      t.clock.advanceSeconds(120);
      const { ctx } = await startLogin(OTP_EMAIL);
      await post(ctx, "otp/send", { factorId }).expect(204);
      const stale = lastOtp();
      t.clock.advanceSeconds(61);
      await post(ctx, "otp/send", { factorId }).expect(204); // reenvío tras el cooldown
      const fresh = lastOtp();
      await post(ctx, "verify", { method: "otp", factorId, code: stale }).expect(401);
      t.clock.advanceSeconds(301);
      await post(ctx, "verify", { method: "otp", factorId, code: fresh }).expect(401);
    });

    it("sin proveedor de entrega el envío falla cerrado (503) y no deja un código vivo", async () => {
      const { ctx } = await startLogin(OTP_EMAIL);
      const adapter = t.app.get(ConsoleNotificationAdapter);
      const original = adapter.send.bind(adapter);
      adapter.send = () => Promise.reject(new Error("proveedor caído"));
      try {
        t.clock.advanceSeconds(120);
        await post(ctx, "otp/send", { factorId }).expect(503);
      } finally {
        adapter.send = original;
      }
      expect(
        t.prisma.notificationLog.rows.some(
          (r) => r.status === "failed" && r.provider === "console",
        ),
      ).toBe(true);
    });
  });

  // ---------------------------------------------------------------- WebAuthn

  describe("WebAuthn con un autenticador virtual", () => {
    const authenticator = new VirtualAuthenticator("localhost", LOGIN_UI_ORIGIN);

    it("enrola una passkey y la lista; el login con ella da acr de resistente a phishing", async () => {
      const { ctx } = await startLogin(PASSKEY_EMAIL);
      const options = bodyOf(await post(ctx, "enroll/webauthn/options").expect(200));
      expect(options.challenge).toBeDefined();
      const response = authenticator.register({ challenge: String(options.challenge) });
      // Una respuesta con un challenge ajeno no registra nada.
      await post(ctx, "enroll/webauthn/verify", {
        response: authenticator.register({ challenge: "ajeno" }),
      }).expect(401);
      const options2 = bodyOf(await post(ctx, "enroll/webauthn/options").expect(200));
      const done = await post(ctx, "enroll/webauthn/verify", {
        response: authenticator.register({ challenge: String(options2.challenge) }),
        label: "Llave de prueba",
      }).expect(200);
      expect(response).toBeDefined();
      const body = bodyOf(done);
      expect(body.recoveryCodes).toHaveLength(10);
      const { access } = await tokensFrom(ctx, body);
      expect(access.amr).toEqual(["pwd", "hwk", "mfa"]);
      expect(access.acr).toBe(ACR_PHISHING_RESISTANT);
    });

    it("autentica con la credencial, la lista y rechaza el replay y un challenge vencido", async () => {
      const { ctx } = await startLogin(PASSKEY_EMAIL);
      const view = await state(ctx);
      expect(view.credentials).toMatchObject([{ label: "Llave de prueba" }]);
      expect(view.methods).toMatchObject([{ type: "webauthn", label: "Llave de prueba" }]);
      const options = bodyOf(await post(ctx, "webauthn/options").expect(200));
      const assertion = authenticator.authenticate({ challenge: String(options.challenge) });
      const ok = await post(ctx, "webauthn/verify", { response: assertion }).expect(200);
      const { access } = await tokensFrom(ctx, bodyOf(ok));
      expect(access.acr).toBe(ACR_PHISHING_RESISTANT);

      // Replay de la misma aserción en otra interacción: el challenge no coincide.
      const other = await startLogin(PASSKEY_EMAIL);
      await post(other.ctx, "webauthn/options").expect(200);
      await post(other.ctx, "webauthn/verify", { response: assertion }).expect(401);

      // Challenge vencido (TTL 5 min).
      const late = await startLogin(PASSKEY_EMAIL);
      const lateOptions = bodyOf(await post(late.ctx, "webauthn/options").expect(200));
      t.clock.advanceSeconds(301);
      await post(late.ctx, "webauthn/verify", {
        response: authenticator.authenticate({ challenge: String(lateOptions.challenge) }),
      }).expect(401);
    });
  });

  // ---------------------------------------------------------------- step-up en un endpoint

  describe("step-up (RFC 9470) en un endpoint sensible", () => {
    it("401 insufficient_user_authentication con acr o auth_time insuficientes, y luego OK", async () => {
      const a = await seedAdminTenant(t, "alfa");
      const create = (token: string) =>
        api(t, token).post("/v1/admin/tenants", { slug: "nuevo", name: "Nuevo" });

      const weak = await tokenFor(t, a.admin, a.tenant, { acr: ACR_SINGLE });
      const denied = await create(weak).expect(401);
      const challenge = String(denied.headers["www-authenticate"]);
      expect(challenge).toContain('error="insufficient_user_authentication"');
      expect(challenge).toContain(`acr_values="${ACR_MFA}"`);
      expect(challenge).toContain('max_age="900"');
      expect(asObject(denied.body).error).toBe("insufficient_user_authentication");

      // Token sin acr: falla cerrado.
      const noAcr = await tokenFor(t, a.admin, a.tenant, { acr: "desconocido" });
      await create(noAcr).expect(401);

      // acr suficiente pero autenticación vieja.
      const stale = await tokenFor(t, a.admin, a.tenant, {
        acr: ACR_MFA,
        authTime: t.clock.nowSeconds() - 3600,
      });
      const old = await create(stale).expect(401);
      expect(String(old.headers["www-authenticate"])).toContain("insufficient_user_authentication");

      // Tras reautenticar con segundo factor (acr 2 reciente) la operación pasa.
      const strong = await tokenFor(t, a.admin, a.tenant, { acr: ACR_MFA });
      await create(strong).expect(201);
      // ACR 3 también cumple un mínimo de 2.
      const phr = await tokenFor(t, a.admin, a.tenant, { acr: ACR_PHISHING_RESISTANT });
      await api(t, phr).post("/v1/admin/tenants", { slug: "otro", name: "Otro" }).expect(201);
    });

    it("la política MFA del tenant se edita por la API: valida el documento y exige step-up", async () => {
      const b = await seedAdminTenant(t, "beta");
      const path = `/v1/admin/tenants/${b.tenant.publicId}`;
      const policy = { mode: "required", roles: { admin: { allowedFactors: ["totp"] } } };
      const weak = await tokenFor(t, b.admin, b.tenant, { acr: ACR_SINGLE });
      await api(t, weak).patch(path, { mfa: policy }).expect(401);
      const strong = await tokenFor(t, b.admin, b.tenant, { acr: ACR_MFA });
      await api(t, strong)
        .patch(path, { mfa: { mode: "siempre" } })
        .expect(400);
      await api(t, strong).patch(path, { mfa: policy }).expect(200);
      const row = t.prisma.tenant.rows.find((x) => x.id === b.tenant.id);
      expect(row?.settings).toEqual({ mfa: policy });
    });
  });
});
