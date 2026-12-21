// Fuente `internal` completa (e2e, sin base): registro, verificación de email, reset de contraseña
// de un solo uso que invalida sesiones, política NIST, lockout por IP y vencimiento de contraseña.
import { hashPassword, verifyPassword } from "@josepanz/guardian-core";
import request from "supertest";
import { ConsoleNotificationAdapter } from "../../src/modules/notifications/console-notification.adapter";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  csrfFor,
  newPkce,
  authorizeQuery,
  obtainCode,
  postInteraction,
  redeem,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const NEW_PASSWORD = "una frase larga y distinta 2026";

describe("fuente internal: registro, verificación y reset (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  let outbox: readonly { template: string; to: string; vars: Record<string, string> }[];

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      FORM_THROTTLE_LIMIT: "500",
      LOGIN_MAX_FAILED_ATTEMPTS: "3",
      LOGIN_IP_MAX_FAILED_ATTEMPTS: "3",
      LOGIN_IP_LOCKOUT_SECONDS: "30",
    });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
    const tenantRow = t.prisma.tenant.rows[0];
    if (tenantRow === undefined) throw new Error("sin tenant");
    tenantRow.settings = { registration: { enabled: true } };
    outbox = t.app.get(ConsoleNotificationAdapter).outbox;
    // Un endpoint suscripto a la familia `user.*`: el registro, la verificación y el reset emiten eventos.
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: tenantRow.id,
        endpointId: "wh_account",
        name: "Cuenta",
        url: "https://hooks.example.com/in",
        events: ["user.*"],
      },
    });
  });

  const eventsOf = (userPublicId: string): string[] =>
    t.prisma.webhookEvent.rows.filter((e) => e.subject === userPublicId).map((e) => String(e.type));
  afterAll(async () => {
    await t.app.close();
  });

  const post = (path: string, body: Record<string, unknown>): request.Test =>
    request(t.app.getHttpServer()).post(path).set("Origin", LOGIN_UI_ORIGIN).send(body);

  const lastLink = (template: string, to: string): URL => {
    const msg = [...outbox].reverse().find((m) => m.template === template && m.to === to);
    if (msg === undefined) throw new Error(`sin mensaje ${template}`);
    return new URL(String(msg.vars.link));
  };

  describe("registro y verificación de email", () => {
    it("registra con respuesta 202, deja la cuenta pendiente y no loguea sin verificar", async () => {
      const email = "nueva@example.com";
      await post("/v1/tenants/demo/register", { email, password: NEW_PASSWORD }).expect(202);
      const user = t.prisma.user.rows.find((u) => u.email === email);
      expect(user).toMatchObject({ status: "pending", emailVerified: false });
      expect(t.prisma.tenantMembership.rows.some((m) => m.userId === user?.id)).toBe(true);

      const login = async (): Promise<number> => {
        const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
        const csrf = await csrfFor(t, id);
        return (await postInteraction(t, id, "login", csrf, { email, password: NEW_PASSWORD }))
          .status;
      };
      expect(await login()).toBe(401);

      const link = lastLink("email-verification", email);
      expect(link.origin + link.pathname).toBe(`${LOGIN_UI_ORIGIN}/verify-email`);
      expect(link.searchParams.get("tenant")).toBe("demo");
      expect(link.toString()).not.toContain(encodeURIComponent(email));
      const token = link.searchParams.get("token") ?? "";
      await post("/v1/tenants/demo/verify-email", { token }).expect(204);
      expect(t.prisma.user.rows.find((u) => u.email === email)).toMatchObject({
        status: "active",
        emailVerified: true,
      });
      expect(await login()).toBe(200);
      // registro y verificación quedaron en el outbox, con el correo solo en `user.created`
      expect(eventsOf(String(user?.publicId))).toEqual(["user.created", "user.email_verified"]);
      expect(t.prisma.webhookEvent.rows[0]?.payload).toMatchObject({
        email,
        origin: "self_registration",
        status: "pending",
      });
      // el token es de un solo uso
      await post("/v1/tenants/demo/verify-email", { token }).expect(400);
    });

    it("el token se guarda solo como HMAC y vence", async () => {
      const email = "vence@example.com";
      await post("/v1/tenants/demo/register", { email, password: NEW_PASSWORD }).expect(202);
      const token = lastLink("email-verification", email).searchParams.get("token") ?? "";
      expect(JSON.stringify(t.prisma.userToken.rows)).not.toContain(token);
      t.clock.advanceSeconds(86_400 + 1);
      await post("/v1/tenants/demo/verify-email", { token }).expect(400);
    });

    it("anti-enumeración: registrar un email existente responde igual y avisa por email", async () => {
      const before = outbox.length;
      const res = await post("/v1/tenants/demo/register", {
        email: EMAIL,
        password: NEW_PASSWORD,
      }).expect(202);
      expect(res.body).toEqual({});
      expect(outbox.slice(before).map((m) => m.template)).toEqual(["account-exists"]);
      expect(t.prisma.user.rows.filter((u) => u.email === EMAIL)).toHaveLength(1);
    });

    it("rechaza la contraseña por política con razones de un conjunto cerrado (422)", async () => {
      const cases: [string, string][] = [
        ["corta", "too_short"],
        ["x".repeat(129), "too_long"],
        ["password1234", "breached"],
        ["aaaaaaaaaaaaaaaa", "trivial"],
        ["politica@example.com-clave", "contains_identifier"],
      ];
      for (const [password, reason] of cases) {
        const res = await post("/v1/tenants/demo/register", {
          email: "politica@example.com",
          password,
        }).expect(422);
        expect(bodyOf(res)).toMatchObject({ code: "PASSWORD_POLICY", reasons: [reason] });
        expect(JSON.stringify(res.body)).not.toContain(password);
      }
      expect(t.prisma.user.rows.some((u) => u.email === "politica@example.com")).toBe(false);
    });

    it("sin composición forzada: una frase en minúsculas de 12+ caracteres es válida", async () => {
      await post("/v1/tenants/demo/register", {
        email: "frase@example.com",
        password: "todo en minusculas y sin numeros",
      }).expect(202);
    });

    it("el registro está apagado por defecto: tenant inexistente o sin habilitar es 404; exige Origin", async () => {
      await post("/v1/tenants/nadie/register", {
        email: "x@example.com",
        password: NEW_PASSWORD,
      }).expect(404);
      await request(t.app.getHttpServer())
        .post("/v1/tenants/demo/register")
        .send({ email: "sinorigen@example.com", password: NEW_PASSWORD })
        .expect(403);
      await request(t.app.getHttpServer())
        .post("/v1/tenants/demo/register")
        .set("Origin", "https://evil.example.org")
        .send({ email: "sinorigen@example.com", password: NEW_PASSWORD })
        .expect(403);
    });
  });

  describe("reset de contraseña", () => {
    it("pedido idéntico exista o no la cuenta; el token cambia la clave e invalida sesiones", async () => {
      const unknown = await post("/v1/tenants/demo/password-reset/request", {
        email: "nadie@example.com",
      }).expect(202);
      const known = await post("/v1/tenants/demo/password-reset/request", { email: EMAIL }).expect(
        202,
      );
      expect(unknown.body).toEqual(known.body);
      expect(outbox.some((m) => m.to === "nadie@example.com")).toBe(false);

      // sesión viva antes del reset (código + refresh)
      const flow = await obtainCode(t, { client: spa });
      const tokens = bodyOf(await redeem(t, spa, flow).expect(200));
      const ssoBefore = t.prisma.ssoSession.rows.filter((s) => s.userId === world.user.id);
      expect(ssoBefore.length).toBeGreaterThan(0);

      const link = lastLink("password-reset", EMAIL);
      expect(link.pathname).toBe("/reset");
      const token = link.searchParams.get("token") ?? "";
      await post("/v1/tenants/demo/password-reset/confirm", { token, password: "corta" }).expect(
        422,
      );
      // la política NO gasta el token
      await post("/v1/tenants/demo/password-reset/confirm", {
        token,
        password: NEW_PASSWORD,
      }).expect(204);

      const credential = t.prisma.userCredential.rows.find((c) => c.userId === world.user.id);
      expect(await verifyPassword(String(credential?.passwordHash), NEW_PASSWORD)).toBe(true);
      expect(await verifyPassword(String(credential?.passwordHash), PASSWORD)).toBe(false);
      for (const s of t.prisma.session.rows.filter((r) => r.userId === world.user.id)) {
        expect(s.revokedAt).toBeInstanceOf(Date);
      }
      for (const s of ssoBefore) expect(s.revokedAt).toBeInstanceOf(Date);
      await request(t.app.getHttpServer())
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(tokens.access_token)}`)
        .expect(401);
      expect(outbox.some((m) => m.template === "password-changed" && m.to === EMAIL)).toBe(true);
      expect(eventsOf(world.user.publicId)).toContain("user.password_changed");
      expect(
        t.prisma.webhookEvent.rows.find((e) => e.type === "user.password_changed")?.payload,
      ).toEqual({ id: world.user.publicId, via: "reset" });

      // un solo uso: el mismo token no vuelve a servir
      await post("/v1/tenants/demo/password-reset/confirm", {
        token,
        password: "otra frase larga 2027",
      }).expect(400);
      // la clave nueva entra y la vieja no
      await obtainCode(t, { client: spa, password: NEW_PASSWORD });
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(401);
    });

    it("un nuevo pedido invalida el token anterior y dos usos concurrentes: gana uno", async () => {
      await post("/v1/tenants/demo/password-reset/request", { email: EMAIL }).expect(202);
      const first = lastLink("password-reset", EMAIL).searchParams.get("token") ?? "";
      await post("/v1/tenants/demo/password-reset/request", { email: EMAIL }).expect(202);
      const second = lastLink("password-reset", EMAIL).searchParams.get("token") ?? "";
      await post("/v1/tenants/demo/password-reset/confirm", {
        token: first,
        password: NEW_PASSWORD,
      }).expect(400);
      const results = await Promise.all([
        post("/v1/tenants/demo/password-reset/confirm", {
          token: second,
          password: "primera frase larga 2028",
        }),
        post("/v1/tenants/demo/password-reset/confirm", {
          token: second,
          password: "segunda frase larga 2028",
        }),
      ]);
      expect(results.map((r) => r.status).sort()).toEqual([204, 400]);
    });

    it("el reset reinicia el lockout de la cuenta", async () => {
      const user = t.prisma.user.rows.find((u) => u.id === world.user.id);
      if (user === undefined) throw new Error("sin usuario");
      user.failedLoginCount = 9;
      user.lockedUntil = new Date(t.clock.nowDate().getTime() + 3_600_000);
      await post("/v1/tenants/demo/password-reset/request", { email: EMAIL }).expect(202);
      const token = lastLink("password-reset", EMAIL).searchParams.get("token") ?? "";
      await post("/v1/tenants/demo/password-reset/confirm", {
        token,
        password: "clave nueva despues del lock",
      }).expect(204);
      expect(user.failedLoginCount).toBe(0);
      expect(user.lockedUntil).toBeNull();
    });
  });

  describe("lockout por IP y vencimiento de contraseña", () => {
    it("tras N fallos entre cuentas distintas responde 429 con Retry-After, y se libera con el tiempo", async () => {
      t.prisma.loginIpLock.rows.length = 0;
      const fail = async (email: string) => {
        const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
        const csrf = await csrfFor(t, id);
        return await postInteraction(t, id, "login", csrf, {
          email,
          password: "clave-incorrecta-1",
        });
      };
      for (const n of [1, 2, 3]) {
        expect((await fail(`inexistente${String(n)}@example.com`)).status).toBe(401); // el 3er fallo bloquea
      }
      const locked = await fail("inexistente4@example.com");
      expect(locked.status).toBe(429);
      expect(Number(locked.headers["retry-after"])).toBeGreaterThan(0);
      // ni la clave correcta pasa mientras dura el bloqueo
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      await postInteraction(t, id, "login", csrf, {
        email: EMAIL,
        password: "clave nueva despues del lock",
      }).expect(429);
      expect(JSON.stringify(t.prisma.loginIpLock.rows)).not.toMatch(/127\.0\.0\.1|::1/);
      t.clock.advanceSeconds(31);
      await postInteraction(t, id, "login", csrf, {
        email: EMAIL,
        password: "clave nueva despues del lock",
      }).expect(200);
    });

    it("sin config no hay vencimiento; con PASSWORD_MAX_AGE_DAYS la contraseña vieja no entra", async () => {
      const aged = await createTestApp({ THROTTLE_LIMIT: "5000", PASSWORD_MAX_AGE_DAYS: "90" });
      try {
        const w = await seedWorld(aged);
        const client = await seedClient(aged, w);
        await obtainCode(aged, { client });
        aged.clock.advanceSeconds(91 * 86_400);
        const id = await startInteraction(aged, authorizeQuery({ client, pkce: newPkce() }));
        const csrf = await csrfFor(aged, id);
        await postInteraction(aged, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(
          401,
        );
        const cred = aged.prisma.userCredential.rows[0];
        if (cred !== undefined) cred.passwordHash = await hashPassword(PASSWORD);
        const user = aged.prisma.user.rows[0];
        expect(user?.failedLoginCount).toBe(0); // el vencimiento no suma fallos
      } finally {
        await aged.app.close();
      }
    });
  });
});
