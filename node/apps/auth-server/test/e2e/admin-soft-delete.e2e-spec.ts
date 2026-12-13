// Borrado lógico uniforme (e2e, sin base): DELETE marca `status`/`deletedAt`, los nombres se
// reutilizan, los listados excluyen lo borrado salvo `?includeDeleted=true` (exige `audit:read`),
// `PATCH status` activa e inactiva, `POST …/restore` y permisos con 409 si están asignados.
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

describe("borrado lógico uniforme (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let adminToken: string;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    a = await seedAdminTenant(t, "soft");
    adminToken = await tokenFor(t, a.admin, a.tenant);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const asAdmin = (): ReturnType<typeof api> => api(t, adminToken);

  it("roles: el DELETE es lógico, el nombre se reutiliza y restaurar devuelve el rol activo", async () => {
    const roles = `${base(a.tenant)}/roles`;
    const created = bodyOf(await asAdmin().post(roles, { name: "soporte" }).expect(201));
    const path = `${roles}/${String(created.id)}`;
    await asAdmin().delete(path).expect(204);
    await asAdmin().get(path).expect(404);
    const row = t.prisma.role.rows.find((r) => r.publicId === created.id);
    expect(row).toMatchObject({ status: "deleted" });
    expect(row?.deletedAt).toBeInstanceOf(Date);
    // el nombre libre se reutiliza (único parcial; el 409 al restaurar sobre un nombre ocupado lo
    // cubre la integración con PostgreSQL real, el fake no impone únicos en `update`)
    await asAdmin().post(roles, { name: "soporte" }).expect(201);
    // un rol que no está borrado no se restaura
    await asAdmin().post(`${roles}/${a.adminRole.publicId}/restore`).expect(409);
    // listado: sin includeDeleted solo lo vivo
    const live = items(await asAdmin().get(roles).expect(200));
    expect(live.map((r) => r.name)).not.toContain("soporte-borrado");
    expect(live.filter((r) => r.name === "soporte")).toHaveLength(1);
    const all = items(await asAdmin().get(`${roles}?includeDeleted=true`).expect(200));
    expect(all.filter((r) => r.name === "soporte")).toHaveLength(2);
    expect(all.find((r) => r.status === "deleted")).toMatchObject({ id: created.id });
  });

  it("restaurar un rol borrado lo deja activo", async () => {
    const roles = `${base(a.tenant)}/roles`;
    const created = bodyOf(await asAdmin().post(roles, { name: "auditoria" }).expect(201));
    await asAdmin()
      .delete(`${roles}/${String(created.id)}`)
      .expect(204);
    const restored = bodyOf(
      await asAdmin()
        .post(`${roles}/${String(created.id)}/restore`)
        .expect(200),
    );
    expect(restored).toMatchObject({ id: created.id, status: "active", deletedAt: null });
  });

  it("includeDeleted exige el permiso de auditoría: sin él, 403", async () => {
    const roles = `${base(a.tenant)}/roles`;
    const user = await makeUser(t, a.tenant.id, "lector@example.com");
    const role = await makeRole(t, a.tenant.id, "lector", ["roles:read"]);
    await assign(t, a.tenant.id, user.id, role.id);
    const token = await tokenFor(t, user, a.tenant);
    await api(t, token).get(roles).expect(200);
    await api(t, token).get(`${roles}?includeDeleted=true`).expect(403);
    await api(t, token).get(`${roles}?includeDeleted=false`).expect(200);
    await api(t, token).get(`${roles}?includeDeleted=quizas`).expect(400);
  });

  it("un rol deshabilitado o borrado no concede permisos", async () => {
    const roles = `${base(a.tenant)}/roles`;
    const user = await makeUser(t, a.tenant.id, "temporal@example.com");
    const role = await makeRole(t, a.tenant.id, "usuarios-ro", ["users:read"]);
    await assign(t, a.tenant.id, user.id, role.id);
    const token = await tokenFor(t, user, a.tenant);
    await api(t, token)
      .get(`${base(a.tenant)}/users`)
      .expect(200);
    await asAdmin().patch(`${roles}/${role.publicId}`, { status: "disabled" }).expect(200);
    await api(t, token)
      .get(`${base(a.tenant)}/users`)
      .expect(403);
    await asAdmin().patch(`${roles}/${role.publicId}`, { status: "active" }).expect(200);
    await api(t, token)
      .get(`${base(a.tenant)}/users`)
      .expect(200);
  });

  it("permisos: PATCH de descripción y estado, y borrado lógico con 409 si está asignado", async () => {
    const created = bodyOf(
      await asAdmin().post("/v1/admin/permissions", { key: "informes:read" }).expect(201),
    );
    const path = `/v1/admin/permissions/${String(created.id)}`;
    const patched = bodyOf(
      await asAdmin().patch(path, { description: "Informes", status: "disabled" }).expect(200),
    );
    expect(patched).toMatchObject({ description: "Informes", status: "disabled" });
    // asignado a un rol: 409
    await makeRole(t, a.tenant.id, "informes", ["informes:read"]);
    await asAdmin().delete(path).expect(409);
    // sin asignar: borrado lógico, la clave se puede volver a crear
    const free = bodyOf(
      await asAdmin().post("/v1/admin/permissions", { key: "libres:read" }).expect(201),
    );
    await asAdmin()
      .delete(`/v1/admin/permissions/${String(free.id)}`)
      .expect(204);
    await asAdmin()
      .patch(`/v1/admin/permissions/${String(free.id)}`, {})
      .expect(404);
    await asAdmin().post("/v1/admin/permissions", { key: "libres:read" }).expect(201);
    const list = items(await asAdmin().get("/v1/admin/permissions?limit=100").expect(200));
    expect(list.filter((p) => p.key === "libres:read")).toHaveLength(1);
    const all = items(
      await asAdmin().get("/v1/admin/permissions?limit=100&includeDeleted=true").expect(200),
    );
    expect(all.filter((p) => p.key === "libres:read")).toHaveLength(2);
  });

  it("fuentes de identidad: borrado lógico, PATCH status y listado con includeDeleted", async () => {
    const sources = `${base(a.tenant)}/identity-sources`;
    const src = bodyOf(
      await asAdmin().post(sources, { kind: "internal", name: "dir" }).expect(201),
    );
    const path = `${sources}/${String(src.id)}`;
    expect(bodyOf(await asAdmin().patch(path, { status: "disabled" }).expect(200))).toMatchObject({
      status: "disabled",
      enabled: false,
    });
    expect(bodyOf(await asAdmin().patch(path, { status: "active" }).expect(200))).toMatchObject({
      status: "active",
      enabled: true,
    });
    await asAdmin().delete(path).expect(204);
    await asAdmin().get(path).expect(404);
    // el nombre se reutiliza
    await asAdmin().post(sources, { kind: "internal", name: "dir" }).expect(201);
    const all = items(await asAdmin().get(`${sources}?includeDeleted=true`).expect(200));
    expect(
      all
        .filter((s) => s.name === "dir")
        .map((s) => s.status)
        .sort(),
    ).toEqual(["active", "deleted"]);
  });

  it("perfiles de cliente: borrado lógico, nombre reutilizable y PATCH status", async () => {
    const profiles = `${base(a.tenant)}/client-profiles`;
    const created = bodyOf(
      await asAdmin()
        .post(profiles, { name: "integrador", allowedAuthModes: ["api_key"] })
        .expect(201),
    );
    const path = `${profiles}/${String(created.id)}`;
    expect(bodyOf(await asAdmin().patch(path, { status: "disabled" }).expect(200))).toMatchObject({
      status: "disabled",
    });
    await asAdmin().delete(path).expect(204);
    await asAdmin().get(path).expect(404);
    await asAdmin()
      .post(profiles, { name: "integrador", allowedAuthModes: ["api_key"] })
      .expect(201);
    const all = items(await asAdmin().get(`${profiles}?includeDeleted=true`).expect(200));
    expect(all.filter((p) => p.name === "integrador")).toHaveLength(2);
  });

  it("usuarios: restore devuelve el usuario deshabilitado y los listados respetan includeDeleted", async () => {
    const users = `${base(a.tenant)}/users`;
    const created = bodyOf(await asAdmin().post(users, { email: "baja@example.com" }).expect(201));
    const path = `${users}/${String(created.id)}`;
    await asAdmin().post(`${path}/restore`).expect(409); // no estaba borrado
    await asAdmin().delete(path).expect(204);
    expect(items(await asAdmin().get(users).expect(200)).map((u) => u.email)).not.toContain(
      "baja@example.com",
    );
    expect(
      items(await asAdmin().get(`${users}?includeDeleted=true`).expect(200)).map((u) => u.email),
    ).toContain("baja@example.com");
    const restored = bodyOf(await asAdmin().post(`${path}/restore`).expect(200));
    expect(restored).toMatchObject({ id: created.id, status: "disabled", deletedAt: null });
    await asAdmin().patch(path, { status: "active" }).expect(200);
  });
});
