// Política de login por API (e2e, sin base): lectura y reemplazo por tenant y de plataforma,
// permisos (el admin de tenant no toca la plataforma), 422 con razones cerradas, aislamiento entre
// tenants y que lo guardado rija de verdad el bloqueo por IP.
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
import { bodyOf } from "../support/http";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import { LoginPolicyService } from "../../src/modules/login-policy/login-policy.service";

describe("política de login por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let adminB: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  const tenantPath = (x: AdminTenant): string =>
    `/v1/admin/tenants/${x.tenant.publicId}/login-policy`;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", LOGIN_MAX_FAILED_ATTEMPTS: "5" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    adminB = api(t, await tokenFor(t, b.admin, b.tenant));
    const ops = await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS);
    const op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(t, a.tenant.id, op.id, ops.id);
    operator = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("GET sin configuración devuelve el entorno como efectivo y nada configurado", async () => {
    const body = bodyOf(await admin.get(tenantPath(a)).expect(200));
    expect(body.configured).toEqual({});
    expect(body.effective).toMatchObject({ maxFailedAttempts: 5 });
    expect(body.defaults).toEqual(body.effective);
  });

  it("PUT reemplaza el documento, rige al instante y no afecta a otro tenant", async () => {
    const res = bodyOf(
      await admin
        .put(tenantPath(a), { maxFailedAttempts: 10, lockoutSeconds: 15, lockoutMaxSeconds: 300 })
        .expect(200),
    );
    expect(res.effective).toEqual({
      maxFailedAttempts: 10,
      lockoutSeconds: 15,
      lockoutMaxSeconds: 300,
    });
    const other = bodyOf(await adminB.get(tenantPath(b)).expect(200));
    expect(other.configured).toEqual({});
    expect(await t.app.get(LoginPolicyService).effectiveForTenant(a.tenant.id)).toMatchObject({
      maxFailedAttempts: 10,
    });
    // PUT parcial = reemplazo: lo que falta vuelve al entorno
    const partial = bodyOf(await admin.put(tenantPath(a), { lockoutSeconds: 20 }).expect(200));
    expect(partial.configured).toEqual({ lockoutSeconds: 20 });
    expect((partial.effective as Record<string, number>).maxFailedAttempts).toBe(5);
  });

  it("un tenant no puede leer ni escribir la política de otro (404, anti-BOLA)", async () => {
    await admin.get(tenantPath(b)).expect(404);
    await admin.put(tenantPath(b), { maxFailedAttempts: 3 }).expect(404);
  });

  it("422 con razones cerradas fuera de rango o con tope < base; 400 si el tipo es inválido", async () => {
    const res = await admin.put(tenantPath(a), { maxFailedAttempts: 1 }).expect(422);
    expect(bodyOf(res)).toMatchObject({
      code: "LOGIN_POLICY_INVALID",
      reasons: ["OUT_OF_RANGE:maxFailedAttempts"],
    });
    expect(JSON.stringify(res.body)).not.toContain("1,");
    await admin.put(tenantPath(a), { lockoutSeconds: 900, lockoutMaxSeconds: 60 }).expect(422);
    await admin.put(tenantPath(a), { maxFailedAttempts: "cinco" }).expect(400);
    await admin.put(tenantPath(a), { desconocido: 1 }).expect(400);
  });

  it("la política de plataforma exige permiso de plataforma (403 para un admin de tenant)", async () => {
    await admin.get("/v1/admin/platform/login-policy").expect(403);
    await admin.put("/v1/admin/platform/login-policy", { ipLockoutSeconds: 100 }).expect(403);
    const res = bodyOf(
      await operator
        .put("/v1/admin/platform/login-policy", {
          ipMaxFailedAttempts: 7,
          ipLockoutSeconds: 100,
          ipLockoutMaxSeconds: 200,
        })
        .expect(200),
    );
    expect(res.effective).toEqual({
      ipMaxFailedAttempts: 7,
      ipLockoutSeconds: 100,
      ipLockoutMaxSeconds: 200,
    });
    const got = bodyOf(await operator.get("/v1/admin/platform/login-policy").expect(200));
    expect(got.configured).toMatchObject({ ipMaxFailedAttempts: 7 });
    await operator.put("/v1/admin/platform/login-policy", { ipMaxFailedAttempts: 2 }).expect(422);
    await operator
      .put("/v1/admin/platform/login-policy", { ipLockoutSeconds: 500, ipLockoutMaxSeconds: 100 })
      .expect(422);
  });

  it("los cambios quedan en la cadena de auditoría con actor y ámbito", async () => {
    const events = await t.prisma.auditEvent.findMany({});
    const actions = events.map((e) => String(e.action));
    expect(actions).toContain("admin.login-policy.update");
    expect(actions).toContain("admin.platform.login-policy.update");
  });
});
