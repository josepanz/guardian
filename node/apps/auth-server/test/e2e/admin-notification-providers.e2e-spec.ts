// Proveedores de notificación en base (e2e, sin base): CRUD, secretos de solo escritura (ninguna
// respuesta ni log los muestra), cadena por canal con prioridad y precedencia sobre el entorno,
// prueba de envío con límite de frecuencia, maker-checker en altas y cambios de secreto, permisos.
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import { NotificationService } from "../../src/modules/notifications/notification.service";

const twilioCreate = vi.fn<(arg: unknown) => Promise<unknown>>();
vi.mock("twilio", () => ({
  __esModule: true,
  default: vi.fn(() => ({ messages: { create: twilioCreate } })),
}));
const sendMail = vi.fn<(arg: unknown) => Promise<unknown>>();
vi.mock("nodemailer", () => ({ createTransport: vi.fn(() => ({ sendMail })) }));

const SECRET = "tok-ultra-secreto-9f8e7d";
const PATH = "/v1/admin/notification-providers";
const twilio = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  channel: "sms",
  type: "twilio",
  name,
  settings: { accountSid: "AC1234567890", from: "+15550100" },
  secret: { authToken: SECRET },
  ...over,
});
const items = (res: { body: unknown }): JsonObject[] => bodyOf(res).items as JsonObject[];

describe("proveedores de notificación en base (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  let checker: ReturnType<typeof api>;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    a = await seedAdminTenant(t, "alfa");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    const ops = await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS);
    const op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(t, a.tenant.id, op.id, ops.id);
    operator = api(t, await tokenFor(t, op, a.tenant));
    const ck = await makeUser(t, a.tenant.id, "checker@alfa.example.com");
    await assign(
      t,
      a.tenant.id,
      ck.id,
      (await makeRole(t, a.tenant.id, "checker", [...PLATFORM_PERMISSIONS, "maker-checker:*"])).id,
    );
    checker = api(t, await tokenFor(t, ck, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });
  beforeEach(() => {
    twilioCreate.mockReset().mockResolvedValue({});
    sendMail.mockReset().mockResolvedValue({});
  });

  it("solo el operador de plataforma administra proveedores (403 al admin de tenant)", async () => {
    await admin.get(PATH).expect(403);
    await admin.post(PATH, twilio("x")).expect(403);
    await admin.delete(`${PATH}/abc`).expect(403);
    await admin.post(`${PATH}/abc/test`, { to: "+15550101" }).expect(403);
  });

  it("alta: 201, secretConfigured y NINGÚN secreto en la respuesta ni en el bloque guardado en claro", async () => {
    const res = await operator.post(PATH, twilio("sms-principal", { priority: 10 })).expect(201);
    const body = bodyOf(res);
    expect(body).toMatchObject({
      channel: "sms",
      type: "twilio",
      name: "sms-principal",
      priority: 10,
      status: "active",
      secretConfigured: true,
    });
    expect(JSON.stringify(res.body)).not.toContain(SECRET);
    expect(Object.keys(body)).not.toContain("secret");
    expect(Object.keys(body)).not.toContain("secretBlock");
    const row = t.prisma.notificationProvider.rows[0];
    expect(String(row?.secretBlock)).toMatch(/^gkb1\./);
    expect(String(row?.secretBlock)).not.toContain(SECRET);
    expect(JSON.stringify(row?.settings)).not.toContain(SECRET);
    // lectura, listado y cadena efectiva: sin secretos
    for (const r of [
      await operator.get(`${PATH}/${String(body.id)}`).expect(200),
      await operator.get(PATH).expect(200),
    ]) {
      expect(JSON.stringify(r.body)).not.toContain(SECRET);
    }
  });

  it("validación: 422 con razones cerradas (tipo/canal, settings, secreto); 409 por nombre repetido", async () => {
    const bad = await operator.post(PATH, twilio("otro", { channel: "email" })).expect(422);
    expect(bodyOf(bad)).toMatchObject({
      code: "NOTIFICATION_PROVIDER_INVALID",
      reasons: ["CHANNEL_TYPE_MISMATCH"],
    });
    const noSecret = await operator.post(PATH, twilio("otro", { secret: undefined })).expect(422);
    expect(bodyOf(noSecret).reasons).toContain("SECRET_REQUIRED:authToken");
    const extra = await operator
      .post(PATH, twilio("otro", { settings: { accountSid: "AC1", from: "+1", host: "h" } }))
      .expect(422);
    expect(bodyOf(extra).reasons).toContain("UNKNOWN_SETTING:host");
    await operator.post(PATH, twilio("Nombre Inválido")).expect(422);
    expect(JSON.stringify(extra.body)).not.toContain(SECRET);
    await operator.post(PATH, twilio("sms-principal")).expect(409);
  });

  it("la cadena de la base manda sobre el entorno, por prioridad, y refleja altas/bajas al instante", async () => {
    const svc = t.app.get(NotificationService);
    const names = async (): Promise<string[]> =>
      ((await svc.providerStatus()).find((c) => c.channel === "sms")?.providers ?? []).map(
        (p) => p.name,
      );
    expect(await names()).toEqual(["sms-principal"]);
    await operator.post(PATH, twilio("sms-respaldo", { priority: 5 })).expect(201);
    expect(await names()).toEqual(["sms-respaldo", "sms-principal"]); // menor prioridad numérica primero
    const status = (await svc.providerStatus()).find((c) => c.channel === "sms");
    expect(status?.source).toBe("database");
    const list = items(await operator.get(PATH).expect(200));
    const backup = list.find((p) => p.name === "sms-respaldo");
    await operator
      .patch(`${PATH}/${String(backup?.id)}/status`, { status: "disabled" })
      .expect(200);
    expect(await names()).toEqual(["sms-principal"]);
    // email no tiene proveedores de base: rige el entorno (console fuera de producción)
    const email = (await svc.providerStatus()).find((c) => c.channel === "email");
    expect(email).toMatchObject({ source: "environment" });
    expect(email?.providers.map((p) => p.name)).toEqual(["console"]);
  });

  it("envía por el proveedor de la base con el secreto abierto (nunca se loguea ni se devuelve)", async () => {
    const svc = t.app.get(NotificationService);
    const ok = await svc.deliver({
      channel: "sms",
      to: "+15550199",
      template: "otp",
      tenantSlug: "alfa",
      vars: { code: "123456", minutes: "5" },
      locale: "es",
    });
    expect(ok).toBe(true);
    expect(twilioCreate).toHaveBeenCalledOnce();
    const call = twilioCreate.mock.calls[0]?.[0] as { to: string; from: string };
    expect(call).toMatchObject({ to: "+15550199", from: "+15550100" });
    const logged = await t.prisma.notificationLog.findMany({});
    expect(logged.at(-1)).toMatchObject({ provider: "sms-principal", status: "sent" });
    expect(JSON.stringify(logged)).not.toContain(SECRET);
  });

  it("prueba de envío: entrega, ledger enmascarado, auditoría y límite de 3 por minuto", async () => {
    const id = String(
      items(await operator.get(PATH).expect(200)).find((p) => p.name === "sms-principal")?.id,
    );
    const res = await operator.post(`${PATH}/${id}/test`, { to: "+15550123" }).expect(200);
    expect(bodyOf(res)).toEqual({ delivered: true });
    expect(twilioCreate).toHaveBeenCalledOnce();
    const log = (await t.prisma.notificationLog.findMany({})).filter(
      (l) => l.template === "provider-test",
    );
    expect(log).toHaveLength(1);
    expect(String(log[0]?.recipientMasked)).not.toContain("5550123");
    const audit = (await t.prisma.auditEvent.findMany({})).map((e) => String(e.action));
    expect(audit).toContain("admin.notification-providers.test");
    await operator.post(`${PATH}/${id}/test`, { to: "+15550123" }).expect(200);
    await operator.post(`${PATH}/${id}/test`, { to: "+15550123" }).expect(200);
    await operator.post(`${PATH}/${id}/test`, { to: "+15550123" }).expect(429);
    await operator.post(`${PATH}/${id}/test`, { to: "no-es-un-telefono" }).expect(422);
  });

  it("la prueba informa el fallo con un código estable, sin el texto del proveedor", async () => {
    twilioCreate.mockRejectedValue(new Error(`boom ${SECRET}`));
    const created = bodyOf(
      await operator.post(PATH, twilio("sms-falla", { priority: 50 })).expect(201),
    );
    const res = await operator
      .post(`${PATH}/${String(created.id)}/test`, { to: "+15550123" })
      .expect(200);
    expect(bodyOf(res)).toEqual({ delivered: false, errorCode: "PROVIDER_ERROR" });
    expect(JSON.stringify(res.body)).not.toContain(SECRET);
    const audit = await t.prisma.auditEvent.findMany({});
    expect(JSON.stringify(audit)).not.toContain(SECRET);
  });

  it("PATCH: cambia settings sin tocar el secreto; un secreto nuevo lo reemplaza; el viejo no se puede leer", async () => {
    const id = String(
      items(await operator.get(PATH).expect(200)).find((p) => p.name === "sms-principal")?.id,
    );
    const before = String(
      t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock,
    );
    const p1 = bodyOf(await operator.patch(`${PATH}/${id}`, { priority: 20 }).expect(200));
    expect(p1).toMatchObject({ priority: 20, secretConfigured: true });
    expect(t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock).toBe(
      before,
    );
    await operator.patch(`${PATH}/${id}`, { secret: { authToken: "otro-token-xyz" } }).expect(200);
    const after = String(
      t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock,
    );
    expect(after).not.toBe(before);
    await operator.patch(`${PATH}/${id}`, { settings: { accountSid: "AC1" } }).expect(422);
  });

  it("borrado lógico: desaparece de la cadena y del listado, descarta el secreto y libera el nombre", async () => {
    const id = String(
      items(await operator.get(PATH).expect(200)).find((p) => p.name === "sms-falla")?.id,
    );
    await operator.delete(`${PATH}/${id}`).expect(204);
    const row = t.prisma.notificationProvider.rows.find((r) => r.publicId === id);
    expect(row).toMatchObject({ status: "deleted", secretBlock: null });
    expect(row?.deletedAt).toBeInstanceOf(Date);
    await operator.get(`${PATH}/${id}`).expect(404);
    expect(items(await operator.get(PATH).expect(200)).map((p) => p.name)).not.toContain(
      "sms-falla",
    );
    await operator.post(PATH, twilio("sms-falla")).expect(201); // nombre reutilizable
  });

  it("email por SMTP: tipos y prueba de envío", async () => {
    const created = await operator
      .post(PATH, {
        channel: "email",
        type: "smtp",
        name: "correo",
        settings: { host: "smtp.example.com", port: 587, user: "u", from: "no-reply@example.com" },
        secret: { password: "pw-secreto-777" },
      })
      .expect(201);
    expect(JSON.stringify(created.body)).not.toContain("pw-secreto");
    const res = await operator
      .post(`${PATH}/${String(bodyOf(created).id)}/test`, { to: "ana@example.com" })
      .expect(200);
    expect(bodyOf(res).delivered).toBe(true);
    expect(sendMail).toHaveBeenCalledOnce();
    await operator
      .post(`${PATH}/${String(bodyOf(created).id)}/test`, { to: "ana@example.com\r\nBcc: x@y.z" })
      .expect(422);
  });

  const tenantRow = (): Record<string, unknown> => {
    const row = t.prisma.tenant.rows.find((r) => r.id === a.tenant.id);
    if (row === undefined) throw new Error("tenant");
    return row;
  };

  describe("maker-checker", () => {
    beforeAll(() => {
      tenantRow().settings = { makerChecker: { enabled: true } };
    });
    afterAll(() => {
      tenantRow().settings = null;
    });

    it("el alta con secreto queda pendiente (202), sin secreto en claro en el pedido; al aprobar se crea", async () => {
      const res = await operator.post(PATH, twilio("sms-mc")).expect(202);
      const requestId = String(bodyOf(res).requestId);
      expect(t.prisma.notificationProvider.rows.some((r) => r.name === "sms-mc")).toBe(false);
      const pending = t.prisma.makerCheckerRequest.rows.find((r) => r.publicId === requestId);
      expect(pending?.action).toBe("notification-provider.create");
      expect(JSON.stringify(pending)).not.toContain(SECRET);
      expect(JSON.stringify(pending)).toContain("gkb1.");
      // el maker no se aprueba a sí mismo (aunque tenga el permiso)
      const own = bodyOf(await checker.post(PATH, twilio("sms-mc-propio")).expect(202));
      await checker
        .post(
          `/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${String(own.requestId)}/approve`,
          {},
        )
        .expect(409);
      expect(t.prisma.notificationProvider.rows.some((r) => r.name === "sms-mc-propio")).toBe(
        false,
      );
      await checker
        .post(`/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${requestId}/approve`, {})
        .expect(200);
      const created = t.prisma.notificationProvider.rows.find((r) => r.name === "sms-mc");
      expect(created?.secretBlock).toMatch(/^gkb1\./);
      // el secreto sellado en el pedido sirve: el proveedor aprobado envía con él
      const id = String(created?.publicId);
      await operator.post(`${PATH}/${id}/test`, { to: "+15550123" }).expect(200);
      expect(twilioCreate).toHaveBeenCalled();
    });

    it("cambiar el secreto también queda pendiente; cambiar la prioridad es directo", async () => {
      const id = String(
        t.prisma.notificationProvider.rows.find((r) => r.name === "sms-mc")?.publicId,
      );
      await operator.patch(`${PATH}/${id}`, { priority: 33 }).expect(200);
      const before = String(
        t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock,
      );
      const res = await operator
        .patch(`${PATH}/${id}`, { secret: { authToken: "nuevo-token-abc" } })
        .expect(202);
      expect(t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock).toBe(
        before,
      );
      await checker
        .post(
          `/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${String(bodyOf(res).requestId)}/approve`,
          {},
        )
        .expect(200);
      expect(
        t.prisma.notificationProvider.rows.find((r) => r.publicId === id)?.secretBlock,
      ).not.toBe(before);
    });

    it("sin secreto (aws-sns) no hace falta aprobación", async () => {
      await operator
        .post(PATH, {
          channel: "sms",
          type: "aws-sns",
          name: "sns",
          settings: { region: "us-east-1" },
        })
        .expect(201);
    });
  });
});
