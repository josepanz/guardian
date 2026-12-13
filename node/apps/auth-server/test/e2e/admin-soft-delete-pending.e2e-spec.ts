// Pendientes del borrado lógico de la 14a (e2e, sin base): includeDeleted y restore también para
// tenants, consumers, sources M2M y sitios de captcha. Lo borrado sale del listado por defecto,
// `includeDeleted` exige `audit:read` (403, no se degrada), restaurar devuelve el recurso
// SUSPENDIDO (se reactiva a propósito), 409 si no estaba borrado y 404 entre tenants.
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
  type Row,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { asObject, bodyOf } from "../support/http";

const base = (tenant: Row): string => `/v1/admin/tenants/${tenant.publicId}`;
const items = (res: { body: unknown }): Record<string, unknown>[] => {
  const list = bodyOf(res).items;
  if (!Array.isArray(list)) throw new Error("sin items");
  return (list as unknown[]).map(asObject);
};

describe("borrado lógico: pendientes de la 14a (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let c: AdminTenant;
  let admin: ReturnType<typeof api>;
  let limited: ReturnType<typeof api>;
  let superAdmin: ReturnType<typeof api>;
  let outsider: ReturnType<typeof api>;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    c = await seedAdminTenant(t, "gamma");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    outsider = api(t, await tokenFor(t, c.admin, c.tenant));
    // Sin audit:read: ve y administra, pero no puede pedir includeDeleted.
    const lim = await makeRole(t, a.tenant.id, "sin-auditoria", [
      "consumers:*",
      "sources:*",
      "captcha:*",
    ]);
    const u = await makeUser(t, a.tenant.id, "limitado@alfa.example.com");
    await assign(t, a.tenant.id, u.id, lim.id);
    limited = api(t, await tokenFor(t, u, a.tenant));
    // Un operador de A, también miembro de B con el rol admin de B: puede borrar y restaurar B.
    const op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(t, a.tenant.id, op.id, a.adminRole.id);
    await t.prisma.tenantMembership.create({ data: { tenantId: b.tenant.id, userId: op.id } });
    await assign(t, b.tenant.id, op.id, b.adminRole.id);
    superAdmin = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("consumers: borrar, ocultar, includeDeleted con permiso, restaurar suspendido y 409 si estaba vivo", async () => {
    const path = `${base(a.tenant)}/consumers`;
    const made = bodyOf(await admin.post(path, { name: "billing" }).expect(201));
    await admin.delete(`${path}/${String(made.id)}`).expect(204);
    expect(items(await admin.get(path).expect(200)).map((x) => x.name)).not.toContain("billing");
    await limited.get(`${path}?includeDeleted=true`).expect(403);
    const all = items(await admin.get(`${path}?includeDeleted=true`).expect(200));
    expect(all.find((x) => x.name === "billing")).toMatchObject({ status: "revoked" });
    expect(all.find((x) => x.name === "billing")?.deletedAt).toEqual(expect.any(String));
    await admin.get(`${path}/${String(made.id)}`).expect(404); // el detalle no ve lo borrado
    const restored = bodyOf(await admin.post(`${path}/${String(made.id)}/restore`).expect(200));
    expect(restored).toMatchObject({ status: "suspended", deletedAt: null });
    expect(items(await admin.get(path).expect(200)).map((x) => x.name)).toContain("billing");
    await admin.post(`${path}/${String(made.id)}/restore`).expect(409);
    // PATCH status lo reactiva a propósito
    await admin.patch(`${path}/${String(made.id)}`, { status: "active" }).expect(200);
    await outsider.post(`${path}/${String(made.id)}/restore`).expect(404);
  });

  it("sources M2M: el DELETE marca deleted_at, no se lista, se restaura suspendido y no cruza tenants", async () => {
    const path = `${base(a.tenant)}/sources`;
    const made = bodyOf(
      await admin
        .post(path, { name: "catalogo", audience: "https://api.example.com/catalogo" })
        .expect(201),
    );
    await admin.delete(`${path}/${String(made.id)}`).expect(204);
    const row = t.prisma.source.rows.find((r) => r.publicId === made.id);
    expect(row).toMatchObject({ status: "revoked" });
    expect(row?.deletedAt).toBeInstanceOf(Date);
    expect(items(await admin.get(path).expect(200)).map((x) => x.name)).not.toContain("catalogo");
    await admin.patch(`${path}/${String(made.id)}`, { name: "otro" }).expect(404); // borrado: no se edita
    await limited.get(`${path}?includeDeleted=true`).expect(403);
    expect(
      items(await admin.get(`${path}?includeDeleted=true`).expect(200)).map((x) => x.name),
    ).toContain("catalogo");
    const restored = bodyOf(await admin.post(`${path}/${String(made.id)}/restore`).expect(200));
    expect(restored).toMatchObject({ status: "suspended", deletedAt: null });
    await admin.post(`${path}/${String(made.id)}/restore`).expect(409);
    await outsider.post(`${base(c.tenant)}/sources/${String(made.id)}/restore`).expect(404);
    await outsider.post(`${path}/${String(made.id)}/restore`).expect(404); // otro tenant: 404
  });

  it("sitios de captcha: borrar oculta el sitio y su sitekey deja de aceptarse; restaurar lo deja suspendido", async () => {
    const path = `${base(a.tenant)}/captcha-sites`;
    const made = bodyOf(
      await admin.post(path, { name: "contacto", allowedHosts: ["www.example.com"] }).expect(201),
    );
    await admin.delete(`${path}/${String(made.id)}`).expect(204);
    const row = t.prisma.captchaSite.rows.find((r) => r.publicId === made.id);
    expect(row).toMatchObject({ status: "revoked" });
    expect(row?.deletedAt).toBeInstanceOf(Date);
    expect(items(await admin.get(path).expect(200)).map((x) => x.name)).not.toContain("contacto");
    await admin.post(`${path}/${String(made.id)}/rotate-secret`).expect(404);
    await limited.get(`${path}?includeDeleted=true`).expect(403);
    const all = items(await admin.get(`${path}?includeDeleted=true`).expect(200));
    expect(all.find((x) => x.name === "contacto")?.deletedAt).toEqual(expect.any(String));
    const restored = bodyOf(await admin.post(`${path}/${String(made.id)}/restore`).expect(200));
    expect(restored).toMatchObject({ status: "suspended", deletedAt: null });
    await admin.post(`${path}/${String(made.id)}/restore`).expect(409);
  });

  it("tenants: includeDeleted lista los borrados del llamador y restore los reactiva (activos)", async () => {
    await superAdmin.delete(`/v1/admin/tenants/${b.tenant.publicId}`).expect(204);
    const live = items(await superAdmin.get("/v1/admin/tenants").expect(200));
    expect(live.map((x) => x.slug)).not.toContain("beta");
    await limited.get("/v1/admin/tenants?includeDeleted=true").expect(403);
    const all = items(await superAdmin.get("/v1/admin/tenants?includeDeleted=true").expect(200));
    expect(all.find((x) => x.slug === "beta")).toMatchObject({ status: "deleted" });
    expect(all.find((x) => x.slug === "beta")?.deletedAt).toEqual(expect.any(String));
    // el borrado ya no se opera por :tenantId (el guard no lo resuelve): 404
    await superAdmin.get(`/v1/admin/tenants/${b.tenant.publicId}`).expect(404);
    // quien no es miembro del tenant borrado no puede restaurarlo (404, anti-BOLA)
    await outsider.post(`/v1/admin/tenants/${b.tenant.publicId}/restore`).expect(404);
    const restored = bodyOf(
      await superAdmin.post(`/v1/admin/tenants/${b.tenant.publicId}/restore`).expect(200),
    );
    expect(restored).toMatchObject({ slug: "beta", status: "active", deletedAt: null });
    expect(
      items(await superAdmin.get("/v1/admin/tenants").expect(200)).map((x) => x.slug),
    ).toContain("beta");
    await superAdmin.post(`/v1/admin/tenants/${b.tenant.publicId}/restore`).expect(409);
    await superAdmin.post("/v1/admin/tenants/no-existe/restore").expect(404);
  });
});
