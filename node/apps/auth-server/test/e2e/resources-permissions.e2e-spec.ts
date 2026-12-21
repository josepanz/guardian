// Recursos (APIs) del integrador, catálogo de permisos y claim `permissions` del access token
// (oleada 18b, e2e sin base): CRUD admin con borrado lógico y auditoría, asignación a roles, step-up,
// aislamiento entre tenants, y el flujo de token con `resource` (aud + permisos de ESE recurso).
import { ACR_SINGLE } from "@josepanz/guardian-core";
import request from "supertest";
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
import { bodyOf } from "../support/http";
import {
  AUDIENCE,
  ISSUER,
  basic,
  obtainCode,
  redeem,
  seedClient,
  seedConfidential,
  seedWorld,
  tokenRequest,
  verifyAccessToken,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const BILLING = "https://billing.example.org";
const BASE = (t: AdminTenant): string => `/v1/admin/tenants/${t.tenant.publicId}/resources`;
const ORDERS_PERMS = [
  { key: "orders:read", description: { es: "Leer pedidos", en: "Read orders", pt: "Ler pedidos" } },
  { key: "orders:write" },
  { key: "orders:items:read" },
];

describe("recursos y permisos de aplicación (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let weak: ReturnType<typeof api>;
  let nobody: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let nb: Row;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    nb = await makeUser(t, a.tenant.id, "nadie@alfa.example.com");
  });
  beforeEach(async () => {
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: ACR_SINGLE }));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    nobody = api(t, await tokenFor(t, nb, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  describe("API de administración", () => {
    let resourceId = "";
    let roleId = "";

    it("sin permiso: 403; crea el recurso con su catálogo i18n", async () => {
      await nobody.get(BASE(a)).expect(403);
      await nobody.post(BASE(a), { identifier: "orders-api", name: "x" }).expect(403);
      const res = await admin
        .post(BASE(a), {
          identifier: AUDIENCE,
          name: "Orders API",
          description: "API de pedidos",
          permissions: ORDERS_PERMS,
        })
        .expect(201);
      const body = bodyOf(res);
      expect(body).toMatchObject({
        identifier: AUDIENCE,
        status: "active",
        permissionsCount: 3,
      });
      expect(
        (body.permissions as { key: string; description: unknown }[]).map(
          ({ key, description }) => ({
            key,
            description,
          }),
        ),
      ).toEqual([
        { key: "orders:items:read", description: null },
        {
          key: "orders:read",
          description: { es: "Leer pedidos", en: "Read orders", pt: "Ler pedidos" },
        },
        { key: "orders:write", description: null },
      ]);
      resourceId = String(body.id);
    });

    it("validación: identificador, claves, descripción y duplicados dan 422 con razones cerradas", async () => {
      const bad = async (body: Record<string, unknown>): Promise<unknown> =>
        bodyOf(await admin.post(BASE(a), body).expect(422)).reasons;
      expect(await bad({ identifier: "con espacio", name: "x" })).toContain("identifier");
      expect(await bad({ identifier: "https://*.example.com", name: "x" })).toContain("identifier");
      expect(
        await bad({ identifier: "r1", name: "x", permissions: [{ key: "Orders:Read" }] }),
      ).toContain("permissions.key");
      expect(await bad({ identifier: "r1", name: "x", permissions: [{ key: "a:*:b" }] })).toContain(
        "permissions.key",
      );
      expect(
        await bad({
          identifier: "r1",
          name: "x",
          permissions: [{ key: "a:b" }, { key: "a:b" }],
        }),
      ).toContain("permissions.duplicate");
      expect(
        await bad({
          identifier: "r1",
          name: "x",
          permissions: [{ key: "a:b", description: { fr: "x" } }],
        }),
      ).toContain("permissions.description");
      // campos no declarados: 400 (whitelist), sin reflejar el valor
      await admin.post(BASE(a), { identifier: "r1", name: "x", extra: "zzz" }).expect(400);
    });

    it("el tope del catálogo es 200 permisos por recurso", async () => {
      const many = Array.from({ length: 201 }, (_, i) => ({ key: `p${String(i)}:read` }));
      // el DTO ya acota a 200 por lote (400); el servicio acota el total (422)
      await admin.post(BASE(a), { identifier: "big", name: "Big", permissions: many }).expect(400);
      const first = Array.from({ length: 200 }, (_, i) => ({ key: `p${String(i)}:read` }));
      const created = bodyOf(
        await admin
          .post(BASE(a), { identifier: "big", name: "Big", permissions: first })
          .expect(201),
      );
      const res = await admin
        .post(`${BASE(a)}/${String(created.id)}/permissions`, { permissions: [{ key: "extra:x" }] })
        .expect(422);
      expect(bodyOf(res).reasons).toContain("permissions.limit");
    });

    it("el identificador es único por tenant (409) y otro tenant puede usar el mismo", async () => {
      await admin.post(BASE(a), { identifier: AUDIENCE, name: "Otra" }).expect(409);
      await other.post(BASE(b), { identifier: AUDIENCE, name: "Orders B" }).expect(201);
    });

    it("lista, detalle y aislamiento entre tenants (anti-BOLA)", async () => {
      const list = bodyOf(await admin.get(BASE(a)).expect(200));
      expect((list.items as { identifier: string }[]).map((r) => r.identifier)).toContain(AUDIENCE);
      expect(bodyOf(await admin.get(`${BASE(a)}/${resourceId}`).expect(200))).toMatchObject({
        identifier: AUDIENCE,
      });
      await other.get(`${BASE(a)}/${resourceId}`).expect(404); // tenant ajeno en la ruta
      await other.get(`${BASE(b)}/${resourceId}`).expect(404); // id ajeno en el tenant propio
      await other
        .put(`${BASE(b)}/${resourceId}/roles/x/permissions`, { permissions: [] })
        .expect(404);
    });

    it("agrega permisos, edita la descripción y rechaza claves repetidas del catálogo", async () => {
      const add = await admin
        .post(`${BASE(a)}/${resourceId}/permissions`, { permissions: [{ key: "orders:delete" }] })
        .expect(201);
      const perms = bodyOf(add).permissions as { id: string; key: string }[];
      expect(perms.map((p) => p.key)).toContain("orders:delete");
      const dup = await admin
        .post(`${BASE(a)}/${resourceId}/permissions`, { permissions: [{ key: "orders:read" }] })
        .expect(422);
      expect(bodyOf(dup).reasons).toContain("permissions.duplicate");
      const del = perms.find((p) => p.key === "orders:delete");
      const upd = await admin
        .patch(`${BASE(a)}/${resourceId}/permissions/${String(del?.id)}`, {
          description: { es: "Borrar pedidos" },
        })
        .expect(200);
      expect(
        (bodyOf(upd).permissions as { key: string; description: unknown }[]).find(
          (p) => p.key === "orders:delete",
        )?.description,
      ).toEqual({ es: "Borrar pedidos" });
    });

    it("asigna permisos del recurso a un rol; una clave fuera del catálogo es 422; exige step-up", async () => {
      const role = await makeRole(t, a.tenant.id, "orders-clerk", []);
      roleId = role.publicId;
      const url = `${BASE(a)}/${resourceId}/roles/${roleId}/permissions`;
      const denied = await weak.put(url, { permissions: ["orders:read"] }).expect(401);
      expect(denied.headers["www-authenticate"]).toContain("insufficient_user_authentication");
      await nobody.put(url, { permissions: ["orders:read"] }).expect(403);
      const outside = await admin.put(url, { permissions: ["billing:read"] }).expect(422);
      expect(bodyOf(outside).reasons).toContain("permissions");
      const ok = await admin
        .put(url, { permissions: ["orders:read", "orders:items:read"] })
        .expect(200);
      expect(bodyOf(ok)).toMatchObject({
        roleId,
        roleName: "orders-clerk",
        permissions: ["orders:items:read", "orders:read"],
      });
      expect((await admin.get(`${BASE(a)}/${resourceId}/grants`).expect(200)).body).toEqual([
        { roleId, roleName: "orders-clerk", permissions: ["orders:items:read", "orders:read"] },
      ]);
      // reemplazo, no suma
      await admin.put(url, { permissions: ["orders:read"] }).expect(200);
      expect(
        (
          (await admin.get(`${BASE(a)}/${resourceId}/grants`).expect(200)).body as {
            permissions: string[];
          }[]
        )[0]?.permissions,
      ).toEqual(["orders:read"]);
    });

    it("asigna permisos a un cliente M2M (20e): allowlist y client_credentials, step-up, reemplazo y auditoría", async () => {
      const mk = async (over: Record<string, unknown>): Promise<string> =>
        String(
          bodyOf(
            await admin
              .post(`/v1/admin/tenants/${a.tenant.publicId}/clients`, {
                name: "Servicio",
                type: "confidential",
                grantTypes: ["client_credentials"],
                scopes: ["reports:read"],
                audiences: [AUDIENCE],
                ...over,
              })
              .expect(201),
          ).id,
        );
      const clientPublicId = await mk({});
      const url = `${BASE(a)}/${resourceId}/clients/${clientPublicId}/permissions`;
      const denied = await weak.put(url, { permissions: ["orders:read"] }).expect(401);
      expect(denied.headers["www-authenticate"]).toContain("insufficient_user_authentication");
      await nobody.put(url, { permissions: ["orders:read"] }).expect(403);
      await other.put(url, { permissions: [] }).expect(404);
      // Clave fuera del catálogo del recurso.
      expect(
        bodyOf(await admin.put(url, { permissions: ["billing:read"] }).expect(422)).reasons,
      ).toContain("permissions");
      const ok = await admin.put(url, { permissions: ["orders:write", "orders:read"] }).expect(200);
      expect(bodyOf(ok)).toMatchObject({
        clientId: clientPublicId,
        clientName: "Servicio",
        permissions: ["orders:read", "orders:write"],
      });
      expect((await admin.get(`${BASE(a)}/${resourceId}/client-grants`).expect(200)).body).toEqual([
        {
          clientId: clientPublicId,
          clientName: "Servicio",
          permissions: ["orders:read", "orders:write"],
        },
      ]);
      await nobody.get(`${BASE(a)}/${resourceId}/client-grants`).expect(403);
      // Reemplazo (no suma) y vaciar quita todo.
      await admin.put(url, { permissions: ["orders:read"] }).expect(200);
      expect(
        (
          (await admin.get(`${BASE(a)}/${resourceId}/client-grants`).expect(200)).body as {
            permissions: string[];
          }[]
        )[0]?.permissions,
      ).toEqual(["orders:read"]);
      await admin.put(url, { permissions: [] }).expect(200);
      expect((await admin.get(`${BASE(a)}/${resourceId}/client-grants`).expect(200)).body).toEqual(
        [],
      );
      // Un cliente sin el recurso en su allowlist, o sin client_credentials, no puede recibirlos.
      const noAud = await mk({ audiences: ["https://otro.example.org"] });
      expect(
        bodyOf(
          await admin
            .put(`${BASE(a)}/${resourceId}/clients/${noAud}/permissions`, {
              permissions: ["orders:read"],
            })
            .expect(422),
        ).reasons,
      ).toContain("client.audience");
      const spa = await mk({
        type: "public",
        tokenEndpointAuthMethod: "none",
        grantTypes: ["authorization_code"],
        redirectUris: ["https://app.example.com/cb"],
        allowedOrigins: ["https://app.example.com"],
        scopes: ["openid"],
      });
      expect(
        bodyOf(
          await admin
            .put(`${BASE(a)}/${resourceId}/clients/${spa}/permissions`, {
              permissions: ["orders:read"],
            })
            .expect(422),
        ).reasons,
      ).toContain("client.grant");
      await admin
        .put(`${BASE(a)}/${resourceId}/clients/inexistente/permissions`, {
          permissions: [],
        })
        .expect(404);
      expect(t.prisma.auditEvent.rows.map((r) => String(r.action))).toContain(
        "admin.resources.grant-client",
      );
    });

    it("borrar un permiso quita sus asignaciones; borrar y restaurar el recurso (vuelve disabled)", async () => {
      const detail = bodyOf(await admin.get(`${BASE(a)}/${resourceId}`).expect(200));
      const read = (detail.permissions as { id: string; key: string }[]).find(
        (p) => p.key === "orders:read",
      );
      await weak.delete(`${BASE(a)}/${resourceId}/permissions/${String(read?.id)}`).expect(401);
      await admin.delete(`${BASE(a)}/${resourceId}/permissions/${String(read?.id)}`).expect(204);
      expect((await admin.get(`${BASE(a)}/${resourceId}/grants`).expect(200)).body).toEqual([]);
      // se puede volver a crear la misma clave (único parcial)
      await admin
        .post(`${BASE(a)}/${resourceId}/permissions`, { permissions: [{ key: "orders:read" }] })
        .expect(201);

      await weak.delete(`${BASE(a)}/${resourceId}`).expect(401);
      await admin.delete(`${BASE(a)}/${resourceId}`).expect(204);
      await admin.get(`${BASE(a)}/${resourceId}`).expect(404);
      const restored = await admin.post(`${BASE(a)}/${resourceId}/restore`).expect(200);
      expect(bodyOf(restored)).toMatchObject({ status: "disabled", deletedAt: null });
      await admin.post(`${BASE(a)}/${resourceId}/restore`).expect(409);
      const active = await admin
        .patch(`${BASE(a)}/${resourceId}`, { status: "active" })
        .expect(200);
      expect(bodyOf(active).status).toBe("active");
    });

    it("cada cambio queda auditado", () => {
      const actions = t.prisma.auditEvent.rows.map((r) => String(r.action));
      for (const verb of [
        "create",
        "add-permissions",
        "update-permission",
        "grant",
        "delete-permission",
        "delete",
        "restore",
        "update",
      ]) {
        expect(actions).toContain(`admin.resources.${verb}`);
      }
    });
  });

  describe("claim `permissions` del access token", () => {
    let world: World;
    let spa: ClientSeed;
    let m2m: ClientSeed;
    let clerk: Row;
    let ordersId = "";

    const permissionsOf = async (token: string): Promise<unknown> =>
      (await verifyAccessToken(t, token, AUDIENCE)).permissions;

    async function resource(
      tenantId: string,
      identifier: string,
      keys: readonly string[],
    ): Promise<{ id: string; perms: Map<string, string> }> {
      const r = await t.prisma.resourceServer.create({
        data: { tenantId, identifier, name: identifier },
      });
      const perms = new Map<string, string>();
      for (const key of keys) {
        const p = await t.prisma.resourcePermission.create({
          data: { tenantId, resourceId: r.id, key },
        });
        perms.set(key, String(p.id));
      }
      return { id: String(r.id), perms };
    }
    const grant = async (tenantId: string, roleId: string, permissionId: string): Promise<void> => {
      await t.prisma.roleResourcePermission.create({
        data: { tenantId, roleId, resourcePermissionId: permissionId },
      });
    };

    async function login(
      client: ClientSeed,
      extra: Record<string, string> = {},
      scope = "openid orders:read orders:write",
    ): Promise<string> {
      const flow = await obtainCode(t, { client, scope, extra });
      return String(bodyOf(await redeem(t, client, flow).expect(200)).access_token);
    }

    beforeAll(async () => {
      world = await seedWorld(t);
      const tid = world.tenant.id;
      const orders = await resource(tid, AUDIENCE, ["orders:read", "orders:write", "orders:*"]);
      ordersId = orders.id;
      const billing = await resource(tid, BILLING, ["billing:read"]);
      const roleA = await makeRole(t, tid, "orders-clerk", []);
      const roleB = await makeRole(t, tid, "billing-viewer", []);
      await grant(tid, roleA.id, orders.perms.get("orders:read") ?? "");
      await grant(tid, roleA.id, orders.perms.get("orders:write") ?? "");
      await grant(tid, roleB.id, billing.perms.get("billing:read") ?? "");
      // un permiso de OTRO recurso asignado al rol de pedidos no debe aparecer en el de pedidos
      await grant(tid, roleA.id, billing.perms.get("billing:read") ?? "");
      clerk = { id: world.user.id, publicId: world.user.publicId };
      await assign(t, tid, world.user.id, roleA.id);
      await assign(t, tid, world.user.id, roleB.id);
      spa = await seedClient(t, world, {
        scopes: ["openid", "orders:read", "orders:write", "reports:read"],
        audiences: [AUDIENCE, BILLING],
      });
      m2m = await seedConfidential(t, world, {
        scopes: ["orders:read", "reports:read"],
        audiences: [AUDIENCE],
      });
    });

    it("con `resource`: aud del recurso y solo SUS permisos (intersección con el catálogo)", async () => {
      const orders = await login(spa, { resource: AUDIENCE });
      const claims = await verifyAccessToken(t, orders, AUDIENCE);
      expect(claims.aud).toEqual([AUDIENCE, ISSUER]);
      expect(claims.permissions).toEqual(["orders:read", "orders:write"]);
      expect(claims.permissions).not.toContain("billing:read");
      const billing = await login(spa, { resource: BILLING }, "openid");
      expect((await verifyAccessToken(t, billing, BILLING)).permissions).toEqual(["billing:read"]);
    });

    it("el scope pedido acota los permisos y nunca los amplía", async () => {
      const narrow = await login(spa, { resource: AUDIENCE }, "openid orders:read");
      expect(await permissionsOf(narrow)).toEqual(["orders:read"]);
    });

    it("con más de un recurso registrado en `aud` no se emite `permissions` (nunca se mezclan)", async () => {
      const both = await login(spa, {}, "openid");
      const claims = await verifyAccessToken(t, both, AUDIENCE);
      expect(claims.aud).toEqual([AUDIENCE, BILLING, ISSUER]);
      expect(claims).not.toHaveProperty("permissions");
    });

    it("el refresh recalcula los permisos: un cambio de roles se nota en el siguiente token", async () => {
      const flow = await obtainCode(t, {
        client: spa,
        scope: "openid orders:read orders:write",
        extra: { resource: AUDIENCE },
      });
      const first = bodyOf(await redeem(t, spa, flow).expect(200));
      expect(await permissionsOf(String(first.access_token))).toEqual([
        "orders:read",
        "orders:write",
      ]);
      const tid = world.tenant.id;
      const roleA = await t.prisma.role.findFirst({
        where: { tenantId: tid, name: "orders-clerk" },
      });
      const read = await t.prisma.resourcePermission.findFirst({
        where: { tenantId: tid, key: "orders:read" },
      });
      await t.prisma.roleResourcePermission.deleteMany({
        where: { roleId: roleA?.id, resourcePermissionId: read?.id },
      });
      const next = bodyOf(
        await tokenRequest(t, {
          grant_type: "refresh_token",
          client_id: spa.clientId,
          refresh_token: String(first.refresh_token),
        }).expect(200),
      );
      expect(await permissionsOf(String(next.access_token))).toEqual(["orders:write"]);
      await grant(world.tenant.id, String(roleA?.id), String(read?.id)); // se repone
    });

    it("roles vencidos o borrados, recurso deshabilitado y permiso borrado: sin permisos", async () => {
      const clerkRole = await t.prisma.role.findFirst({
        where: { tenantId: world.tenant.id, name: "orders-clerk" },
      });
      // vencido
      await t.prisma.userRole.update({
        where: { userId_roleId: { userId: clerk.id, roleId: clerkRole?.id } },
        data: { expiresAt: new Date(t.clock.nowDate().getTime() - 1000) },
      });
      expect(await permissionsOf(await login(spa, { resource: AUDIENCE }))).toEqual([]);
      await t.prisma.userRole.update({
        where: { userId_roleId: { userId: clerk.id, roleId: clerkRole?.id } },
        data: { expiresAt: null },
      });
      // rol borrado lógicamente
      await t.prisma.role.update({
        where: { id: clerkRole?.id },
        data: { deletedAt: new Date(), status: "deleted" },
      });
      expect(await permissionsOf(await login(spa, { resource: AUDIENCE }))).toEqual([]);
      await t.prisma.role.update({
        where: { id: clerkRole?.id },
        data: { deletedAt: null, status: "active" },
      });
      // recurso deshabilitado: el token se emite como siempre, sin claim
      const res = await t.prisma.resourceServer.findFirst({
        where: { tenantId: world.tenant.id, identifier: AUDIENCE },
      });
      await t.prisma.resourceServer.update({
        where: { id: res?.id },
        data: { status: "disabled" },
      });
      expect(await permissionsOf(await login(spa, { resource: AUDIENCE }))).toBeUndefined();
      await t.prisma.resourceServer.update({ where: { id: res?.id }, data: { status: "active" } });
      expect(await permissionsOf(await login(spa, { resource: AUDIENCE }))).toEqual([
        "orders:read",
        "orders:write",
      ]);
    });

    it("solo cuentan recursos del mismo tenant del cliente (aislamiento)", async () => {
      // el tenant `alfa` registra el mismo identificador y le asigna permisos a un rol suyo
      const foreign = "https://shared.example.org";
      const mine = await resource(a.tenant.id, foreign, ["x:read"]);
      const role = await makeRole(t, a.tenant.id, "x-role", []);
      await grant(a.tenant.id, role.id, mine.perms.get("x:read") ?? "");
      const cli = await seedClient(t, world, { scopes: ["openid"], audiences: [foreign] });
      const token = await login(cli, { resource: foreign }, "openid");
      expect((await verifyAccessToken(t, token, foreign)).aud).toEqual([foreign, ISSUER]);
      expect(await permissionsOf2(token, foreign)).toBeUndefined();
    });

    async function permissionsOf2(token: string, aud: string): Promise<unknown> {
      return (await verifyAccessToken(t, token, aud)).permissions;
    }

    it("M2M (20e): permisos = los ASIGNADOS al cliente (∩ catálogo); el scope solo acota", async () => {
      const call = async (client: ClientSeed, scope: string): Promise<unknown> => {
        const res = await request(t.app.getHttpServer())
          .post("/oauth2/token")
          .set("Authorization", basic(client.clientId, client.secret ?? ""))
          .type("form")
          .send({ grant_type: "client_credentials", scope, resource: AUDIENCE })
          .expect(200);
        return permissionsOf(String(bodyOf(res).access_token));
      };
      // Sin asignación: tener el scope NO da el permiso.
      expect(await call(m2m, "orders:read reports:read")).toEqual([]);
      const orders = await t.prisma.resourcePermission.findMany({
        where: { tenantId: world.tenant.id },
      });
      const idOf = (key: string): string =>
        String(orders.find((p) => p.key === key && p.resourceId === ordersId)?.id);
      await t.prisma.clientResourcePermission.create({
        data: {
          tenantId: world.tenant.id,
          clientId: m2m.id,
          resourcePermissionId: idOf("orders:read"),
        },
      });
      await t.prisma.clientResourcePermission.create({
        data: {
          tenantId: world.tenant.id,
          clientId: m2m.id,
          resourcePermissionId: idOf("orders:write"),
        },
      });
      // Lo asignado, aunque el scope pedido no sea del catálogo; permisos fuera del catálogo no aparecen.
      expect(await call(m2m, "reports:read")).toEqual(["orders:read", "orders:write"]);
      // El scope acota, nunca amplía (reports:read no es del catálogo).
      expect(await call(m2m, "orders:read reports:read")).toEqual(["orders:read"]);
      // Un permiso de OTRO recurso asignado al cliente no sale en el token de este.
      const billingPerm = String(
        (await t.prisma.resourcePermission.findMany({ where: { key: "billing:read" } }))[0]?.id,
      );
      await t.prisma.clientResourcePermission.create({
        data: { tenantId: world.tenant.id, clientId: m2m.id, resourcePermissionId: billingPerm },
      });
      expect(await call(m2m, "reports:read")).toEqual(["orders:read", "orders:write"]);
      // Si el recurso sale de la allowlist del cliente, ya no se asignan (el token tampoco lo emite).
      await t.prisma.client.update({ where: { id: m2m.id }, data: { audiences: [BILLING] } });
      const gone = await request(t.app.getHttpServer())
        .post("/oauth2/token")
        .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
        .type("form")
        .send({ grant_type: "client_credentials", scope: "reports:read", resource: AUDIENCE })
        .expect(400);
      expect(gone.body).toMatchObject({ error: "invalid_target" });
      await t.prisma.client.update({ where: { id: m2m.id }, data: { audiences: [AUDIENCE] } });
    });

    it("un `resource` fuera de la allowlist del cliente es invalid_target", async () => {
      for (const resourceId of [BILLING, "https://evil.example.com"]) {
        const res = await request(t.app.getHttpServer())
          .post("/oauth2/token")
          .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
          .type("form")
          .send({ grant_type: "client_credentials", scope: "orders:read", resource: resourceId })
          .expect(400);
        expect(res.body).toMatchObject({ error: "invalid_target" });
      }
    });

    it("la introspección expone `permissions`", async () => {
      const token = await login(spa, { resource: AUDIENCE });
      const intro = await request(t.app.getHttpServer())
        .post("/oauth2/introspect")
        .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
        .type("form")
        .send({ token })
        .expect(200);
      expect(bodyOf(intro)).toMatchObject({
        active: true,
        permissions: ["orders:read", "orders:write"],
      });
    });

    it("un atributo mapeado no puede forjar `permissions` (claim reservado)", async () => {
      await t.prisma.user.update({
        where: { id: world.user.id },
        data: { mappedClaims: { permissions: ["orders:*"] } },
      });
      const token = await login(spa, { resource: BILLING }, "openid");
      expect(await permissionsOf2(token, BILLING)).toEqual(["billing:read"]);
    });
  });
});
