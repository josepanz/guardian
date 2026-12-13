// Device authorization grant (RFC 8628) contra PostgreSQL REAL: el flujo completo, el canje ATÓMICO
// (dos polls simultáneos tras la aprobación: uno solo recibe tokens), el `user_code` de un solo ingreso
// bajo carrera y la purga de lo vencido. Lo que el fake no prueba: únicos, `updateMany` condicional y
// el `increment` del intervalo con requests concurrentes.
import request from "supertest";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  csrfFor,
  postInteraction,
  seedClient,
  seedWorld,
  tokenRequest,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const DEVICE = "urn:ietf:params:oauth:grant-type:device_code";

describe.skipIf(!REAL_DB)("device grant (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let world: World;
  let tv: ClientSeed;
  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    prisma = t.app.get(PrismaService);
    world = await seedWorld(t);
    tv = await seedClient(t, world, {
      grantTypes: [DEVICE],
      redirectUris: [],
      scopes: ["openid", "reports:read"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const start = async (): Promise<{ deviceCode: string; userCode: string }> => {
    const body = bodyOf(
      await http()
        .post("/oauth2/device_authorization")
        .type("form")
        .send({ client_id: tv.clientId, scope: "reports:read" })
        .expect(200),
    );
    return { deviceCode: String(body.device_code), userCode: String(body.user_code) };
  };
  const verify = (userCode: string): request.Test =>
    http().post("/v1/device/verify").set("Origin", LOGIN_UI_ORIGIN).send({ userCode });
  const poll = (deviceCode: string): request.Test =>
    tokenRequest(t, { grant_type: DEVICE, client_id: tv.clientId, device_code: deviceCode });

  async function approve(userCode: string): Promise<void> {
    const id = String(bodyOf(await verify(userCode).expect(200)).interactionId);
    const csrf = await csrfFor(t, id);
    await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(200);
    const consent = bodyOf(await postInteraction(t, id, "consent", csrf, { approve: true }));
    const resume = new URL(String(consent.resumeUrl));
    await http()
      .get(resume.pathname + resume.search)
      .expect(302);
  }

  it("flujo completo con la base: solo HMAC guardado, aprobación y canje", async () => {
    const { deviceCode, userCode } = await start();
    const row = await prisma.deviceAuthorization.findFirstOrThrow({
      orderBy: { createdAt: "desc" },
    });
    expect(row).toMatchObject({ status: "pending", scope: "reports:read", claimedAt: null });
    expect(JSON.stringify(row)).not.toContain(deviceCode);
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("authorization_pending");
    await approve(userCode);
    expect(
      await prisma.deviceAuthorization.findFirstOrThrow({ where: { id: row.id } }),
    ).toMatchObject({ status: "approved" });
    // El inicio y la aprobación quedan en la cadena de auditoría con su código del catálogo.
    const events = await prisma.auditEvent.findMany({
      where: { action: { in: ["device.start", "device.approve"] } },
      select: { action: true, code: true, outcome: true },
    });
    expect(events).toEqual(
      expect.arrayContaining([
        { action: "device.start", code: "DEVICE_AUTHORIZATION_STARTED", outcome: "success" },
        { action: "device.approve", code: "DEVICE_AUTHORIZATION_APPROVED", outcome: "success" },
      ]),
    );
    t.clock.advanceSeconds(11);
    const tokens = bodyOf(await poll(deviceCode).expect(200));
    expect(tokens.scope).toBe("reports:read");
    expect(
      (await prisma.deviceAuthorization.findFirstOrThrow({ where: { id: row.id } })).status,
    ).toBe("consumed");
  });

  it("dos canjes simultáneos del mismo device_code aprobado: uno solo recibe tokens", async () => {
    const { deviceCode, userCode } = await start();
    await approve(userCode);
    t.clock.advanceSeconds(11);
    const results = await Promise.all([poll(deviceCode), poll(deviceCode), poll(deviceCode)]);
    const statuses = results.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 400, 400]);
    const ok = results.find((r) => r.status === 200);
    expect(typeof bodyOf(ok ?? { body: {} }).access_token).toBe("string");
  });

  it("el mismo user_code ingresado a la vez desde varios lados: una sola interacción", async () => {
    const { userCode } = await start();
    const results = await Promise.all([verify(userCode), verify(userCode), verify(userCode)]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 404, 404]);
  });

  it("polls simultáneos pendientes suben el intervalo de forma atómica y la purga borra lo vencido", async () => {
    const { deviceCode } = await start();
    await poll(deviceCode); // primer poll: pending y fija lastPolledAt
    await Promise.all([poll(deviceCode), poll(deviceCode)]);
    const row = await prisma.deviceAuthorization.findFirstOrThrow({
      orderBy: { createdAt: "desc" },
    });
    expect(row.intervalSeconds).toBe(15); // 5 + 2 x slow_down, sin pisarse
    t.clock.advanceSeconds(900 + 3601);
    const purge = await t.app.get(PurgeService).run();
    expect(purge.purged && (purge.counts.deviceAuthorization ?? 0) > 0).toBe(true);
    expect(await prisma.deviceAuthorization.count()).toBe(0);
  });
});
