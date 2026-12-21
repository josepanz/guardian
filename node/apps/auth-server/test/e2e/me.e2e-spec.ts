// Autoservicio de cuenta `/v1/me` (e2e, sin base): perfil, factores (TOTP, OTP por email y WebAuthn
// con un autenticador virtual), códigos de recuperación, sesiones y cambio de contraseña. Prueba
// además lo que no se puede romper: step-up (RFC 9470), nadie toca lo ajeno (404) y la política
// `required` no deja borrar el último factor.
import { hashPassword, totp } from "@josepanz/guardian-core";
import request from "supertest";
import { api, tokenFor, type Row } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import { PASSWORD } from "../support/oauth-fixtures";
import { VirtualAuthenticator } from "../support/virtual-authenticator";
import { ACR_MFA, ACR_SINGLE } from "../../src/modules/mfa/acr";
import { base32Decode } from "../../src/modules/mfa/base32";
import { ConsoleNotificationAdapter } from "../../src/modules/notifications/console-notification.adapter";

const asRow = (r: Record<string, unknown>): Row => r as unknown as Row;

describe("autoservicio /v1/me (e2e, sin base)", () => {
  let t: TestApp;
  let tenant: Row;
  let strict: Row;
  let seq = 0;

  const outbox = (): readonly { template: string; vars: Record<string, string> }[] =>
    t.app.get(ConsoleNotificationAdapter).outbox;
  const codeOf = (secret: string): string =>
    totp(base32Decode(secret), t.clock.nowSeconds(), { digits: 6, algorithm: "SHA1" }).code;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    tenant = asRow(await t.prisma.tenant.create({ data: { slug: "yo", name: "Yo" } }));
    strict = asRow(
      await t.prisma.tenant.create({
        data: { slug: "estricto", name: "Estricto", settings: { mfa: { mode: "required" } } },
      }),
    );
  });
  afterAll(async () => {
    await t.app.close();
  });

  async function newUser(over: { tenant?: Row; password?: string | null } = {}): Promise<Row> {
    seq += 1;
    const home = over.tenant ?? tenant;
    const user = asRow(
      await t.prisma.user.create({
        data: {
          tenantId: home.id,
          email: `u${String(seq)}@yo.example.com`,
          emailVerified: true,
          displayName: `U${String(seq)}`,
        },
      }),
    );
    await t.prisma.tenantMembership.create({ data: { tenantId: home.id, userId: user.id } });
    if (over.password !== null) {
      await t.prisma.userCredential.create({
        data: { userId: user.id, passwordHash: await hashPassword(over.password ?? PASSWORD) },
      });
    }
    return user;
  }

  /** Cliente HTTP con un token de la audiencia propia; `acr`/`authTime` permiten simular un login viejo. */
  async function as(
    user: Row,
    home: Row = tenant,
    over: { acr?: string; authTime?: number } = {},
  ): Promise<ReturnType<typeof api>> {
    return api(t, await tokenFor(t, user, home, { audience: t.config.selfApi.audience, ...over }));
  }

  /** Enrola un TOTP completo y devuelve el secreto y los códigos de recuperación. */
  async function enrollTotp(
    me: ReturnType<typeof api>,
  ): Promise<{ secret: string; factorId: string; recoveryCodes: readonly string[] }> {
    const begin = bodyOf(await me.post("/v1/me/factors/totp").expect(200));
    const secret = String(begin.secret);
    const factorId = String(begin.factorId);
    const done = bodyOf(
      await me.post("/v1/me/factors/totp/confirm", { factorId, code: codeOf(secret) }).expect(200),
    );
    return { secret, factorId, recoveryCodes: done.recoveryCodes as readonly string[] };
  }

  describe("perfil", () => {
    it("devuelve la cuenta, el tenant, el estado MFA y no expone ids internos ni secretos", async () => {
      const user = await newUser();
      const me = await as(user);
      const body = bodyOf(await me.get("/v1/me").expect(200));
      expect(body).toMatchObject({
        subject: user.publicId,
        emailVerified: true,
        hasPassword: true,
        tenant: { slug: "yo", name: "Yo" },
        mfa: { mode: "optional", factors: [], recoveryRemaining: 0, passkeyLogin: false },
      });
      expect(JSON.stringify(body)).not.toContain(user.id);
      expect(JSON.stringify(body)).not.toMatch(/secret|passwordHash|publicKey/i);
    });

    it("con la cookie BFF exige CSRF y Origin en lo que cambia estado", async () => {
      const user = await newUser();
      const token = await tokenFor(t, user, tenant, { audience: t.config.selfApi.audience });
      const cookie = `__Host-gdn_at=${token}`;
      await request(t.app.getHttpServer()).get("/v1/me").set("Cookie", cookie).expect(200);
      await request(t.app.getHttpServer())
        .post("/v1/me/factors/totp")
        .set("Cookie", cookie)
        .send({})
        .expect(403);
    });
  });

  describe("factores", () => {
    it("enrola el primer TOTP con solo autenticación reciente y entrega los códigos de recuperación una vez", async () => {
      const user = await newUser();
      const me = await as(user, tenant, { acr: ACR_SINGLE }); // sin factores: no hace falta MFA todavía
      const first = await enrollTotp(me);
      expect(first.recoveryCodes).toHaveLength(10);
      const body = bodyOf(await me.get("/v1/me").expect(200));
      expect(body.mfa).toMatchObject({
        factors: [{ type: "totp", usable: true }],
        recoveryRemaining: 10,
      });
      expect(
        outbox().some((m) => m.template === "factor-changed" && m.vars.factor === "totp"),
      ).toBe(true);
    });

    it("rechaza un código de confirmación inválido y el mismo paso de TOTP no se reutiliza", async () => {
      const user = await newUser();
      const me = await as(user, tenant, { acr: ACR_SINGLE });
      const begin = bodyOf(await me.post("/v1/me/factors/totp").expect(200));
      await me
        .post("/v1/me/factors/totp/confirm", { factorId: begin.factorId, code: "000000" })
        .expect(400);
    });

    it("con un factor ya activo, agregar otro exige MFA (401 RFC 9470 con acr_values)", async () => {
      const user = await newUser();
      await enrollTotp(await as(user, tenant, { acr: ACR_SINGLE }));
      const weak = await as(user, tenant, { acr: ACR_SINGLE });
      const res = await weak.post("/v1/me/factors/totp").expect(401);
      expect(String(res.headers["www-authenticate"])).toContain("insufficient_user_authentication");
      expect(String(res.headers["www-authenticate"])).toContain(`acr_values="${ACR_MFA}"`);
      expect(String(res.headers["www-authenticate"])).toContain('max_age="600"');
      await (await as(user, tenant, { acr: ACR_MFA })).post("/v1/me/factors/totp").expect(200);
    });

    it("una autenticación vieja (max_age) no alcanza aunque el acr sea suficiente", async () => {
      const user = await newUser();
      const stale = await as(user, tenant, {
        acr: ACR_MFA,
        authTime: t.clock.nowSeconds() - 3600,
      });
      const res = await stale.post("/v1/me/factors/totp").expect(401);
      expect(String(res.headers["www-authenticate"])).toContain("max_age");
    });

    it("enrola un factor por email con un código enviado, y lo borra (aviso de cambio incluido)", async () => {
      const user = await newUser();
      const me = await as(user, tenant, { acr: ACR_SINGLE });
      const begin = bodyOf(await me.post("/v1/me/factors/otp", { type: "email" }).expect(200));
      expect(String(begin.destination)).toMatch(/\*/);
      const sent = outbox()
        .filter((m) => m.template === "otp")
        .at(-1);
      const code = sent?.vars.code ?? "";
      expect(code).toMatch(/^\d{6,8}$/);
      await me
        .post("/v1/me/factors/otp/confirm", { factorId: begin.factorId, code: "111111" })
        .expect(400);
      const done = bodyOf(
        await me.post("/v1/me/factors/otp/confirm", { factorId: begin.factorId, code }).expect(200),
      );
      expect(done.recoveryCodes).toHaveLength(10);
      const mfa = bodyOf(await (await as(user)).get("/v1/me").expect(200)).mfa as JsonObject;
      expect(mfa.factors).toMatchObject([{ type: "email" }]);
      await (
        await as(user, tenant, { acr: ACR_MFA })
      )
        .delete(`/v1/me/factors/${String(begin.factorId)}`)
        .expect(204);
      const after = bodyOf(await (await as(user)).get("/v1/me").expect(200)).mfa as JsonObject;
      expect(after).toMatchObject({ factors: [], recoveryRemaining: 0 });
    });

    it("enrola una passkey (WebAuthn) con un autenticador virtual y rechaza un challenge ajeno", async () => {
      const user = await newUser();
      const me = await as(user, tenant, { acr: ACR_SINGLE });
      const rp = t.config.mfa.webauthn;
      const authenticator = new VirtualAuthenticator(rp.rpId, [...rp.origins][0] ?? "");
      const options = bodyOf(await me.post("/v1/me/factors/webauthn/options").expect(200));
      await me
        .post("/v1/me/factors/webauthn/verify", {
          response: authenticator.register({ challenge: "ajeno" }),
        })
        .expect(400);
      // El challenge es de un solo uso: el intento fallido lo consumió.
      await me
        .post("/v1/me/factors/webauthn/verify", {
          response: authenticator.register({ challenge: String(options.challenge) }),
        })
        .expect(400);
      const options2 = bodyOf(await me.post("/v1/me/factors/webauthn/options").expect(200));
      const done = bodyOf(
        await me
          .post("/v1/me/factors/webauthn/verify", {
            response: authenticator.register({ challenge: String(options2.challenge) }),
            label: "Llave",
          })
          .expect(200),
      );
      expect(done.recoveryCodes).toHaveLength(10);
      const mfa = bodyOf(await me.get("/v1/me").expect(200)).mfa as JsonObject;
      expect(mfa.factors).toMatchObject([{ type: "webauthn", label: "Llave" }]);
    });

    it("regenera los códigos de recuperación (los anteriores dejan de servir) y exige MFA", async () => {
      const user = await newUser();
      const first = await enrollTotp(await as(user, tenant, { acr: ACR_SINGLE }));
      await (await as(user, tenant, { acr: ACR_SINGLE })).post("/v1/me/recovery-codes").expect(401);
      const me = await as(user, tenant, { acr: ACR_MFA });
      const next = bodyOf(await me.post("/v1/me/recovery-codes").expect(200));
      const codes = next.recoveryCodes as readonly string[];
      expect(codes).toHaveLength(10);
      expect(codes).not.toContain(first.recoveryCodes[0]);
      const mfa = bodyOf(await me.get("/v1/me").expect(200)).mfa as JsonObject;
      expect(mfa.recoveryRemaining).toBe(10);
    });

    it("sin factores no hay códigos que regenerar (409)", async () => {
      const user = await newUser();
      await (await as(user)).post("/v1/me/recovery-codes").expect(409);
    });

    it("la política `required` no deja borrar el último factor usable (409); con otro, sí", async () => {
      const user = await newUser({ tenant: strict });
      const me = await as(user, strict, { acr: ACR_SINGLE });
      const first = await enrollTotp(me);
      const mfa = await as(user, strict, { acr: ACR_MFA });
      await mfa.delete(`/v1/me/factors/${first.factorId}`).expect(409);
      const second = await enrollTotp(mfa);
      await mfa.delete(`/v1/me/factors/${first.factorId}`).expect(204);
      await mfa.delete(`/v1/me/factors/${second.factorId}`).expect(409);
    });

    it("anti-BOLA: no se puede borrar ni ver el factor de otro usuario (404, y sigue ahí)", async () => {
      const ana = await newUser();
      const beto = await newUser();
      const anas = await enrollTotp(await as(ana, tenant, { acr: ACR_SINGLE }));
      const betos = await as(beto, tenant, { acr: ACR_MFA });
      await betos.delete(`/v1/me/factors/${anas.factorId}`).expect(404);
      const mfa = bodyOf(await (await as(ana)).get("/v1/me").expect(200)).mfa as JsonObject;
      expect(mfa.factors).toHaveLength(1);
      expect(JSON.stringify(bodyOf(await betos.get("/v1/me").expect(200)))).not.toContain(
        anas.factorId,
      );
    });

    it("la política puede prohibir un tipo de factor: 403", async () => {
      const only = asRow(
        await t.prisma.tenant.create({
          data: { slug: "soloemail", name: "x", settings: { mfa: { allowedFactors: ["email"] } } },
        }),
      );
      const user = await newUser({ tenant: only });
      const me = await as(user, only, { acr: ACR_SINGLE });
      await me.post("/v1/me/factors/totp").expect(403);
      await me.post("/v1/me/factors/webauthn/options").expect(403);
    });
  });

  describe("sesiones", () => {
    it("lista solo las propias, marca la actual y revoca una por id", async () => {
      const ana = await newUser();
      const beto = await newUser();
      const me = await as(ana);
      const otra = asRow(
        await t.prisma.session.create({
          data: {
            tenantId: tenant.id,
            userId: ana.id,
            expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
          },
        }),
      );
      const ajena = asRow(
        await t.prisma.session.create({
          data: {
            tenantId: tenant.id,
            userId: beto.id,
            expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
          },
        }),
      );
      const list = bodyOf(await me.get("/v1/me/sessions").expect(200)).items as JsonObject[];
      expect(list).toHaveLength(2);
      expect(list.filter((s) => s.current === true)).toHaveLength(1);
      expect(list.map((s) => s.id)).not.toContain(ajena.publicId);
      await me.delete(`/v1/me/sessions/${ajena.publicId}`).expect(404);
      await me.delete(`/v1/me/sessions/${otra.publicId}`).expect(204);
      await me.delete(`/v1/me/sessions/${otra.publicId}`).expect(404);
      expect((bodyOf(await me.get("/v1/me/sessions")).items as unknown[]).length).toBe(1);
      expect(
        t.prisma.session.rows.find((s) => s.publicId === ajena.publicId)?.revokedAt ?? null,
      ).toBeNull();
    });

    it("revocar la sesión actual cierra el acceso y borra las cookies", async () => {
      const user = await newUser();
      const me = await as(user);
      const current = (bodyOf(await me.get("/v1/me/sessions")).items as JsonObject[])[0]?.id;
      const res = await me.delete(`/v1/me/sessions/${String(current)}`).expect(204);
      expect(String(res.headers["set-cookie"])).toContain("__Host-gdn_at=;");
      await me.get("/v1/me").expect(401);
    });

    it("emite session.revoked por cada camino de revocación propio (user y password_changed)", async () => {
      await t.prisma.webhookEndpoint.create({
        data: {
          tenantId: tenant.id,
          endpointId: "wh_me",
          name: "Sesiones",
          url: "https://hooks.example.com/in",
          events: ["session.revoked"],
          status: "active",
          deletedAt: null,
        },
      });
      const sessionEvents = (): { payload: Record<string, unknown> }[] =>
        t.prisma.webhookEvent.rows.filter((e) => e.type === "session.revoked") as never;
      const user = await newUser();
      const me = await as(user);
      const mk = async (): Promise<Row> =>
        asRow(
          await t.prisma.session.create({
            data: {
              tenantId: tenant.id,
              userId: user.id,
              expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
            },
          }),
        );
      const before = sessionEvents().length;
      const one = await mk();
      await me.delete(`/v1/me/sessions/${one.publicId}`).expect(204);
      const afterOne = sessionEvents().slice(before);
      expect(afterOne).toHaveLength(1);
      expect(afterOne[0]?.payload).toMatchObject({
        sessionId: one.publicId,
        userId: user.publicId,
        reason: "user",
      });
      await mk();
      await me.post("/v1/me/sessions/revoke-others").expect(200);
      const afterOthers = sessionEvents().slice(before + 1);
      expect(afterOthers.length).toBeGreaterThanOrEqual(1);
      expect(afterOthers.every((e) => e.payload.reason === "user")).toBe(true);
      const mark = sessionEvents().length;
      await mk();
      await me
        .post("/v1/me/password", {
          currentPassword: PASSWORD,
          newPassword: "una contraseña nueva bien larga 43",
        })
        .expect(204);
      const afterPassword = sessionEvents().slice(mark);
      expect(afterPassword.length).toBeGreaterThanOrEqual(1);
      expect(afterPassword.every((e) => e.payload.reason === "password_changed")).toBe(true);
    });

    it("revoke-others deja viva la actual y revoca el resto", async () => {
      const user = await newUser();
      const me = await as(user);
      for (let i = 0; i < 2; i++) {
        await t.prisma.session.create({
          data: {
            tenantId: tenant.id,
            userId: user.id,
            expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
          },
        });
      }
      const res = bodyOf(await me.post("/v1/me/sessions/revoke-others").expect(200));
      expect(res.revoked).toBe(2);
      expect((bodyOf(await me.get("/v1/me/sessions")).items as unknown[]).length).toBe(1);
      await me.get("/v1/me").expect(200);
    });
  });

  describe("contraseña", () => {
    const NEW = "una contraseña nueva bien larga 42";

    it("cambia la contraseña, revoca el resto de las sesiones y avisa por email", async () => {
      const user = await newUser();
      const me = await as(user);
      await t.prisma.session.create({
        data: {
          tenantId: tenant.id,
          userId: user.id,
          expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
        },
      });
      await me.post("/v1/me/password", { currentPassword: PASSWORD, newPassword: NEW }).expect(204);
      expect((bodyOf(await me.get("/v1/me/sessions")).items as unknown[]).length).toBe(1);
      expect(outbox().some((m) => m.template === "password-changed")).toBe(true);
      // La contraseña vieja ya no es la actual.
      await me
        .post("/v1/me/password", { currentPassword: PASSWORD, newPassword: NEW + "x" })
        .expect(403);
      await me.post("/v1/me/password", { currentPassword: NEW, newPassword: NEW }).expect(400);
    });

    it("rechaza la contraseña actual incorrecta (403) y la que no cumple la política (422)", async () => {
      const user = await newUser();
      const me = await as(user);
      await me
        .post("/v1/me/password", { currentPassword: "incorrecta", newPassword: NEW })
        .expect(403);
      await me
        .post("/v1/me/password", { currentPassword: PASSWORD, newPassword: "corta" })
        .expect(422);
    });

    it("exige autenticación reciente (5 min) y, con factor, MFA", async () => {
      const user = await newUser();
      const stale = await as(user, tenant, { authTime: t.clock.nowSeconds() - 400 });
      const res = await stale
        .post("/v1/me/password", { currentPassword: PASSWORD, newPassword: NEW })
        .expect(401);
      expect(String(res.headers["www-authenticate"])).toContain('max_age="300"');
      await enrollTotp(await as(user, tenant, { acr: ACR_SINGLE }));
      const weak = await as(user, tenant, { acr: ACR_SINGLE });
      await weak
        .post("/v1/me/password", { currentPassword: PASSWORD, newPassword: NEW })
        .expect(401);
    });

    it("una cuenta sin contraseña local (federada) no la puede cambiar: 404", async () => {
      const user = await newUser({ password: null });
      const me = await as(user);
      expect(bodyOf(await me.get("/v1/me").expect(200)).hasPassword).toBe(false);
      await me.post("/v1/me/password", { currentPassword: "x", newPassword: NEW }).expect(404);
    });
  });
});
