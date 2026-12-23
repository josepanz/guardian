// Maker-checker opcional (e2e, sin base): asignar roles privilegiados, conceder permisos directos y
// crear tenants exigen la aprobación de una segunda persona distinta, dentro del mismo tenant.
import {
  api,
  assign,
  ensurePermission,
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

describe("maker-checker (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let maker: ReturnType<typeof api>;
  let checker: ReturnType<typeof api>;
  let checker2: ReturnType<typeof api>;
  let outsider: ReturnType<typeof api>;
  let makerRow: Row;
  let checkerRow: Row;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      MAKER_CHECKER_ENABLED: "true",
      MAKER_CHECKER_TTL_SECONDS: "300",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    await ensurePermission(t, "users:read");
    makerRow = a.admin;
    checkerRow = await makeUser(t, a.tenant.id, "checker@alfa.example.com");
    const checker2Row = await makeUser(t, a.tenant.id, "checker2@alfa.example.com");
    for (const u of [checkerRow, checker2Row]) await assign(t, a.tenant.id, u.id, a.adminRole.id);
    maker = api(t, await tokenFor(t, makerRow, a.tenant));
    checker = api(t, await tokenFor(t, checkerRow, a.tenant));
    checker2 = api(t, await tokenFor(t, checker2Row, a.tenant));
    outsider = api(t, await tokenFor(t, b.admin, b.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  const requests = (tenant: Row): string => `${base(tenant)}/maker-checker`;
  const roleUrl = (user: Row, role: Row): string =>
    `${base(a.tenant)}/users/${user.publicId}/roles/${role.publicId}`;

  describe("rol privilegiado", () => {
    it("queda pendiente, no tiene efecto hasta que otra persona lo aprueba y el maker no se aprueba a sí mismo", async () => {
      const target = await makeUser(t, a.tenant.id, "nuevoadmin@alfa.example.com");
      const targetApi = api(t, await tokenFor(t, target, a.tenant));
      const res = await maker.put(roleUrl(target, a.adminRole)).expect(202);
      const requestId = String(bodyOf(res).requestId);
      expect(bodyOf(res)).toMatchObject({ status: "pending" });
      expect(t.prisma.userRole.rows.some((r) => r.userId === target.id)).toBe(false);
      await targetApi.get(`${base(a.tenant)}/users`).expect(403);

      const pending = await checker.get(`${requests(a.tenant)}?status=pending`).expect(200);
      const listed = (bodyOf(pending).items as unknown[]).map(asObject);
      expect(listed.map((r) => r.id)).toContain(requestId);
      expect(listed.find((r) => r.id === requestId)).toMatchObject({
        action: "role.assign",
        status: "pending",
        requestedBy: `user:${makerRow.publicId}`,
      });

      await maker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(409); // el maker no se aprueba
      const approved = await checker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(200);
      expect(bodyOf(approved)).toMatchObject({
        status: "approved",
        decidedBy: `user:${checkerRow.publicId}`,
      });
      await targetApi.get(`${base(a.tenant)}/users`).expect(200);
      // una vez decidido no se puede volver a decidir
      await checker2.post(`${requests(a.tenant)}/${requestId}/approve`).expect(409);
      await checker2.post(`${requests(a.tenant)}/${requestId}/reject`).expect(409);
    });

    it("rechazar no aplica nada y deja el motivo", async () => {
      const target = await makeUser(t, a.tenant.id, "rechazado@alfa.example.com");
      const requestId = String(
        bodyOf(await maker.put(roleUrl(target, a.adminRole)).expect(202)).requestId,
      );
      const rejected = await checker
        .post(`${requests(a.tenant)}/${requestId}/reject`, { reason: "sin justificación" })
        .expect(200);
      expect(bodyOf(rejected)).toMatchObject({ status: "rejected" });
      expect(t.prisma.userRole.rows.some((r) => r.userId === target.id)).toBe(false);
      const row = t.prisma.makerCheckerRequest.rows.find((r) => r.publicId === requestId);
      expect(row?.reason).toBe("sin justificación");
    });

    it("dos aprobaciones simultáneas: gana una sola y el rol se aplica una vez", async () => {
      const target = await makeUser(t, a.tenant.id, "carrera@alfa.example.com");
      const requestId = String(
        bodyOf(await maker.put(roleUrl(target, a.adminRole)).expect(202)).requestId,
      );
      const url = `${requests(a.tenant)}/${requestId}/approve`;
      const results = await Promise.all([checker.post(url), checker2.post(url)]);
      expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
      expect(t.prisma.userRole.rows.filter((r) => r.userId === target.id)).toHaveLength(1);
    });

    it("los roles no privilegiados se asignan directo, sin aprobación", async () => {
      const target = await makeUser(t, a.tenant.id, "directo@alfa.example.com");
      const plain = await makeRole(t, a.tenant.id, "lector-plano", ["users:read"]);
      const res = await maker.put(roleUrl(target, plain)).expect(200);
      expect(bodyOf(res)).toEqual({ status: "applied" });
      expect(t.prisma.userRole.rows.some((r) => r.userId === target.id)).toBe(true);
    });

    it("un pedido vence: pasado el TTL ya no se puede aprobar", async () => {
      const target = await makeUser(t, a.tenant.id, "vencido@alfa.example.com");
      const requestId = String(
        bodyOf(await maker.put(roleUrl(target, a.adminRole)).expect(202)).requestId,
      );
      t.clock.advanceSeconds(301);
      await checker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(409);
      expect(t.prisma.userRole.rows.some((r) => r.userId === target.id)).toBe(false);
    });
  });

  describe("permisos directos", () => {
    it("siempre pasan por aprobación cuando el maker-checker está activo", async () => {
      const target = await makeUser(t, a.tenant.id, "directa@alfa.example.com");
      const targetApi = api(t, await tokenFor(t, target, a.tenant));
      const res = await maker
        .post(`${base(a.tenant)}/users/${target.publicId}/permissions`, {
          permission: "users:read",
          conditions: { ipRange: ["127.0.0.0/8", "::1/128"] },
        })
        .expect(202);
      const requestId = String(bodyOf(res).requestId);
      await targetApi.get(`${base(a.tenant)}/users`).expect(403);
      await checker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(200);
      await targetApi.get(`${base(a.tenant)}/users`).expect(200);
      const stored = t.prisma.userPermission.rows.find((p) => p.userId === target.id);
      expect(stored?.conditions).toEqual({ ipRange: ["127.0.0.0/8", "::1/128"] });
    });
  });

  describe("creación de tenants", () => {
    it("queda pendiente en el tenant de origen y se aprovisiona al aprobarse, con el maker como administrador", async () => {
      const res = await maker
        .post("/v1/admin/tenants", { slug: "omega", name: "Omega" })
        .expect(202);
      const requestId = String(bodyOf(res).requestId);
      expect(t.prisma.tenant.rows.some((x) => x.slug === "omega")).toBe(false);
      await maker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(409);
      await checker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(200);
      const created = t.prisma.tenant.rows.find((x) => x.slug === "omega");
      expect(created).toBeDefined();
      const list = await maker.get("/v1/admin/tenants").expect(200);
      const slugs = (bodyOf(list).items as unknown[]).map((x) => asObject(x).slug);
      expect(slugs).toContain("omega");
      await maker.get(`/v1/admin/tenants/${String(created?.publicId)}/users`).expect(200);
      // el que aprobó NO queda como miembro del tenant nuevo
      await checker.get(`/v1/admin/tenants/${String(created?.publicId)}/users`).expect(404);
    });

    it("si el ejecutor falla (slug repetido, 409) el pedido sigue pendiente con el error registrado, se puede reintentar y se audita el intento", async () => {
      const first = String(
        bodyOf(await maker.post("/v1/admin/tenants", { slug: "dupe", name: "Dupe" }).expect(202))
          .requestId,
      );
      const second = String(
        bodyOf(await maker.post("/v1/admin/tenants", { slug: "dupe", name: "Dupe 2" }).expect(202))
          .requestId,
      );
      await checker.post(`${requests(a.tenant)}/${first}/approve`).expect(200);
      await checker.post(`${requests(a.tenant)}/${second}/approve`).expect(409);
      const row = (): Row | undefined =>
        t.prisma.makerCheckerRequest.rows.find((r) => r.publicId === second);
      expect(row()).toMatchObject({
        status: "pending",
        decidedBy: null,
        decidedAt: null,
        lastErrorCode: "HTTP_409",
        attempts: 1,
      });
      expect(t.prisma.tenant.rows.filter((x) => x.slug === "dupe")).toHaveLength(1);
      // sigue visible como pendiente, con el código cerrado y sin datos del pedido
      const list = bodyOf(await checker.get(`${requests(a.tenant)}?status=pending`).expect(200));
      const view = (list.items as unknown[]).map(asObject).find((r) => r.id === second);
      expect(view).toMatchObject({ status: "pending", lastError: "HTTP_409", attempts: 1 });
      // el intento fallido queda en la auditoría (outcome failure) y no como aprobación
      const failed = t.prisma.auditEvent.rows.filter(
        (e) => e.action === "maker-checker.approve" && e.outcome === "failure",
      );
      expect(failed).toHaveLength(1);
      expect(failed[0]).toMatchObject({
        code: "MAKER_CHECKER_APPROVAL_FAILED",
        reason: "tenant.create:HTTP_409",
      });
      // reintento: sigue fallando igual (otro 409) y cuenta el intento; otro checker también puede
      await checker2.post(`${requests(a.tenant)}/${second}/approve`).expect(409);
      expect(row()).toMatchObject({ status: "pending", attempts: 2 });
      // y se puede rechazar para cerrarlo
      await checker.post(`${requests(a.tenant)}/${second}/reject`).expect(200);
      expect(row()).toMatchObject({ status: "rejected" });
    });

    it("quien no tiene maker-checker:approve no puede decidir (403)", async () => {
      const weak = await makeUser(t, a.tenant.id, "debil@alfa.example.com");
      const role = await makeRole(t, a.tenant.id, "ver-pedidos", ["maker-checker:read"]);
      await assign(t, a.tenant.id, weak.id, role.id);
      const weakApi = api(t, await tokenFor(t, weak, a.tenant));
      const res = await maker
        .post("/v1/admin/tenants", { slug: "sigma", name: "Sigma" })
        .expect(202);
      const requestId = String(bodyOf(res).requestId);
      await weakApi.get(requests(a.tenant)).expect(200);
      await weakApi.post(`${requests(a.tenant)}/${requestId}/approve`).expect(403);
    });

    it("aprobar exige MFA reciente en quien aprueba (en toda acción, no solo las de master key); rechazar no", async () => {
      const weakChecker = await makeUser(t, a.tenant.id, "sin-mfa@alfa.example.com");
      await assign(t, a.tenant.id, weakChecker.id, a.adminRole.id);
      const noMfa = api(t, await tokenFor(t, weakChecker, a.tenant, { acr: "urn:guardian:acr:1" }));
      const stale = api(
        t,
        await tokenFor(t, weakChecker, a.tenant, { authTime: t.clock.nowSeconds() - 1_000 }),
      );
      const requestId = String(
        bodyOf(await maker.post("/v1/admin/tenants", { slug: "tau", name: "Tau" }).expect(202))
          .requestId,
      );
      for (const weak of [noMfa, stale]) {
        const denied = await weak.post(`${requests(a.tenant)}/${requestId}/approve`).expect(401);
        expect(bodyOf(denied).error).toBe("insufficient_user_authentication");
      }
      // el pedido sigue pendiente (no se decidió ni se creó el tenant) y con MFA fresco se aprueba
      const list = bodyOf(await checker.get(`${requests(a.tenant)}?status=pending`).expect(200));
      expect((list.items as unknown[]).map((r) => asObject(r).id)).toContain(requestId);
      await checker.post(`${requests(a.tenant)}/${requestId}/approve`).expect(200);
      // rechazar con un token débil sí se permite: negarse siempre es seguro
      const other = String(
        bodyOf(
          await maker.post("/v1/admin/tenants", { slug: "upsilon", name: "Upsilon" }).expect(202),
        ).requestId,
      );
      await noMfa.post(`${requests(a.tenant)}/${other}/reject`).expect(200);
    });
  });

  describe("aislamiento y auditoría", () => {
    it("los pedidos de un tenant no existen para otro (404) ni se ven en su listado", async () => {
      const target = await makeUser(t, a.tenant.id, "aislado@alfa.example.com");
      const requestId = String(
        bodyOf(await maker.put(roleUrl(target, a.adminRole)).expect(202)).requestId,
      );
      await outsider.post(`${requests(a.tenant)}/${requestId}/approve`).expect(404); // no es miembro de alfa
      await outsider.post(`${requests(b.tenant)}/${requestId}/approve`).expect(404); // su tenant, id ajeno
      const own = await outsider.get(requests(b.tenant)).expect(200);
      expect(JSON.stringify(own.body)).not.toContain(requestId);
      await checker2.post(`${requests(a.tenant)}/id-que-no-existe/approve`).expect(404);
    });

    it("se audita cada paso, sin datos personales", () => {
      const actions = t.prisma.auditEvent.rows.map((e) => e.action);
      expect(actions).toEqual(
        expect.arrayContaining([
          "maker-checker.submit",
          "maker-checker.approve",
          "maker-checker.reject",
        ]),
      );
      expect(JSON.stringify(t.prisma.auditEvent.rows)).not.toMatch(/@alfa\.example\.com/);
    });

    it("el override por tenant gana sobre la configuración global", async () => {
      const row = t.prisma.tenant.rows.find((x) => x.id === a.tenant.id);
      if (row !== undefined) row.settings = { makerChecker: { enabled: false } };
      const target = await makeUser(t, a.tenant.id, "sinmc@alfa.example.com");
      const res = await maker.put(roleUrl(target, a.adminRole)).expect(200);
      expect(bodyOf(res)).toEqual({ status: "applied" });
    });
  });
});
