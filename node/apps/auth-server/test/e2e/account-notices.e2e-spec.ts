// Avisos de cuenta no bloqueantes (e2e, sin base): contraseña por vencer y nombre faltante. Se ven
// SOLO tras una autenticación exitosa (paso `notice` de la interacción) y en `GET /v1/me`; "Más
// tarde" continúa el flujo OAuth; `PATCH /v1/me` edita el nombre (no el email) y queda auditado.
import { hashPassword } from "@josepanz/guardian-core";
import request from "supertest";
import { api, tokenFor, type Row } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  PASSWORD,
  authorizeQuery,
  csrfFor,
  newPkce,
  postInteraction,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const DAY = 86_400;

const tenantRow = async (t: TestApp, world: World): Promise<Row> =>
  (await t.prisma.tenant.findFirst({ where: { id: world.tenant.id } })) as unknown as Row;

async function boot(env: Record<string, string>): Promise<{
  t: TestApp;
  world: World;
  client: ClientSeed;
}> {
  const t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000", ...env });
  const world = await seedWorld(t);
  return { t, world, client: await seedClient(t, world) };
}

async function login(
  t: TestApp,
  client: ClientSeed,
  email = EMAIL,
  password = PASSWORD,
): Promise<{ id: string; csrf: string; res: request.Response }> {
  const id = await startInteraction(t, authorizeQuery({ client, pkce: newPkce() }));
  const csrf = await csrfFor(t, id);
  const res = await postInteraction(t, id, "login", csrf, { email, password });
  return { id, csrf, res };
}

describe("aviso de vencimiento de contraseña (PASSWORD_EXPIRY_WARNING_DAYS)", () => {
  let t: TestApp;
  let world: World;
  let client: ClientSeed;
  beforeAll(async () => {
    ({ t, world, client } = await boot({
      PASSWORD_MAX_AGE_DAYS: "90",
      PASSWORD_EXPIRY_WARNING_DAYS: "14",
    }));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("lejos del umbral: el login sigue directo al consentimiento o al resume (sin aviso)", async () => {
    t.clock.advanceSeconds(10 * DAY);
    const { res } = await login(t, client);
    expect(res.status).toBe(200);
    expect(["consent", "resume"]).toContain(bodyOf(res).next);
  });

  it("dentro del umbral: tras autenticar devuelve `notice`; GET notices da los días y cómo continuar", async () => {
    t.clock.advanceSeconds(70 * DAY); // 80 días de antigüedad: quedan 10
    const { id, csrf, res } = await login(t, client);
    expect(bodyOf(res)).toEqual({ next: "notice" });
    const notices = bodyOf(
      await request(t.app.getHttpServer()).get(`/v1/interactions/${id}/notices`).expect(200),
    );
    expect(notices).toMatchObject({
      passwordDaysRemaining: 10,
      passwordExpiryWarning: true,
      missingName: false,
    });
    expect(typeof notices.passwordExpiresAt).toBe("string");
    // "Más tarde" continúa: el siguiente paso del flujo OAuth, sin bloquear.
    const next = (notices.continue as { next: string }).next;
    expect(["consent", "resume"]).toContain(next);
    if (next === "consent") {
      const done = await postInteraction(t, id, "consent", csrf, { approve: true }).expect(200);
      expect(bodyOf(done).next).toBe("resume");
    }
  });

  it("nada se revela antes de autenticar: contraseña mala = 401 genérico y notices = 404", async () => {
    const id = await startInteraction(t, authorizeQuery({ client, pkce: newPkce() }));
    const csrf = await csrfFor(t, id);
    const bad = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: "mala mala mala 1",
    });
    expect(bad.status).toBe(401);
    expect(JSON.stringify(bad.body)).not.toMatch(/notice|expires|remaining|days/i);
    await request(t.app.getHttpServer()).get(`/v1/interactions/${id}/notices`).expect(404);
    await request(t.app.getHttpServer())
      .get(`/v1/interactions/inexistente-inexistente/notices`)
      .expect(404);
  });

  it("GET /v1/me expone vencimiento y días restantes", async () => {
    const user = (await t.prisma.user.findFirst({ where: { id: world.user.id } })) as Row;
    const me = api(
      t,
      await tokenFor(t, user, await tenantRow(t, world), {
        audience: t.config.selfApi.audience,
      }),
    );
    const body = bodyOf(await me.get("/v1/me").expect(200));
    expect(body).toMatchObject({
      passwordDaysRemaining: 10,
      passwordExpiryWarning: true,
      missingName: false,
    });
    expect(typeof body.passwordExpiresAt).toBe("string");
  });

  it("al cambiar la contraseña desaparece el aviso", async () => {
    const cred = t.prisma.userCredential.rows.find((c) => c.userId === world.user.id);
    if (cred === undefined) throw new Error("sin credencial");
    cred.passwordChangedAt = t.clock.nowDate();
    cred.passwordHash = await hashPassword(PASSWORD);
    const { res } = await login(t, client);
    expect(["consent", "resume"]).toContain(bodyOf(res).next);
  });
});

describe("aviso desactivado o sin vencimiento", () => {
  it("umbral 0 (default): nunca avisa, aunque la contraseña esté por vencer", async () => {
    const { t, client } = await boot({ PASSWORD_MAX_AGE_DAYS: "90" });
    try {
      t.clock.advanceSeconds(85 * DAY);
      const { res } = await login(t, client);
      expect(["consent", "resume"]).toContain(bodyOf(res).next);
    } finally {
      await t.app.close();
    }
  });

  it("umbral sin PASSWORD_MAX_AGE_DAYS: se ignora (las contraseñas no vencen)", async () => {
    const { t, client } = await boot({ PASSWORD_EXPIRY_WARNING_DAYS: "30" });
    try {
      t.clock.advanceSeconds(400 * DAY);
      const { res } = await login(t, client);
      expect(["consent", "resume"]).toContain(bodyOf(res).next);
    } finally {
      await t.app.close();
    }
  });
});

describe("nombre faltante y edición del nombre", () => {
  let t: TestApp;
  let world: World;
  let client: ClientSeed;
  let user: Row;
  beforeAll(async () => {
    ({ t, world, client } = await boot({}));
    user = (await t.prisma.user.findFirst({ where: { id: world.user.id } })) as Row;
    await t.prisma.user.update({ where: { id: world.user.id }, data: { displayName: null } });
  });
  afterAll(async () => {
    await t.app.close();
  });
  const me = async () =>
    api(
      t,
      await tokenFor(t, user, await tenantRow(t, world), {
        audience: t.config.selfApi.audience,
      }),
    );

  it("sin nombre: el login muestra el paso de aviso y GET /v1/me lo indica", async () => {
    const { id, res } = await login(t, client);
    expect(bodyOf(res)).toEqual({ next: "notice" });
    const notices = bodyOf(
      await request(t.app.getHttpServer()).get(`/v1/interactions/${id}/notices`).expect(200),
    );
    expect(notices).toMatchObject({ missingName: true, passwordExpiryWarning: false });
    expect(notices).not.toHaveProperty("passwordExpiresAt"); // sin vencimiento configurado
    expect(bodyOf(await (await me()).get("/v1/me").expect(200))).toMatchObject({
      missingName: true,
    });
  });

  it("PATCH /v1/me edita el nombre normalizado, audita y deja de avisar; el email no se edita", async () => {
    const client2 = await me();
    const res = bodyOf(
      await client2.patch("/v1/me", { displayName: "  Ana   María  O'Neil-Pérez " }).expect(200),
    );
    expect(res).toEqual({ displayName: "Ana María O'Neil-Pérez" });
    const body = bodyOf(await client2.get("/v1/me").expect(200));
    expect(body).toMatchObject({ displayName: "Ana María O'Neil-Pérez", missingName: false });
    expect(body.email).toBe(EMAIL);
    await client2.patch("/v1/me", { email: "otro@example.com" }).expect(400);
    await client2.patch("/v1/me", { displayName: "Ana", email: "otro@example.com" }).expect(400);
    expect((await t.prisma.user.findFirst({ where: { id: world.user.id } }))?.email).toBe(EMAIL);
    const events = t.prisma.auditEvent.rows.filter((e) => e.action === "me.profile.update");
    expect(events.map((e) => e.outcome)).toEqual(["success"]);
    const { res: after } = await login(t, client);
    expect(["consent", "resume"]).toContain(bodyOf(after).next);
  });

  it.each([
    ["vacío", ""],
    ["solo espacios", "    "],
    ["etiqueta HTML", "<b>Ana</b>"],
    ["caracteres de control", "Ana\u0000"],
    ["demasiado largo", "a".repeat(101)],
    ["símbolos", "Ana $$$"],
    ["empieza con signo", "-Ana"],
  ])("rechaza un nombre inválido (%s) con 400", async (_n, displayName) => {
    await (await me()).patch("/v1/me", { displayName }).expect(400);
  });

  it("sin identidad: 401", async () => {
    await request(t.app.getHttpServer()).patch("/v1/me").send({ displayName: "Ana" }).expect(401);
  });
});
