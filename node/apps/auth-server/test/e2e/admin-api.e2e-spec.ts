// API de administración (e2e, sin base): permisos por ruta, aislamiento por tenant (404 para lo
// ajeno), RBAC con comodín y vencimiento, ABAC, escalada de privilegios, membresías, fuentes de
// identidad con rulesets, y auditoría. El maker-checker está en admin-maker-checker.e2e-spec.ts.
import request from "supertest";
import { AuditService } from "../../src/modules/audit/audit.service";
import { CsrfService } from "../../src/modules/session/csrf.service";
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
const items = (res: { body: unknown }): Record<string, unknown>[] => {
  const list = bodyOf(res).items;
  if (!Array.isArray(list)) throw new Error("sin items");
  return (list as unknown[]).map(asObject);
};

describe("API de administración (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let adminToken: string;
  let adminB: string;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      OUTBOUND_ALLOWED_HOSTS: "verifier.example.com,ldap.example.com,idp.example.com",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    for (const key of ["users:read", "roles:read", "tenants:delete"]) {
      await ensurePermission(t, key);
    }
    adminToken = await tokenFor(t, a.admin, a.tenant);
    adminB = await tokenFor(t, b.admin, b.tenant);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const asAdmin = (): ReturnType<typeof api> => api(t, adminToken);

  describe("autenticación y permisos", () => {
    it("sin token, con token mal formado o de otra audiencia: 401", async () => {
      await api(t, undefined).get("/v1/admin/tenants").expect(401);
      await api(t, "no-es-un-token-pero-es-largo-0123456789").get("/v1/admin/tenants").expect(401);
      const other = await tokenFor(t, a.admin, a.tenant, { audience: "https://api.example.com" });
      await api(t, other).get("/v1/admin/tenants").expect(401);
    });

    it("token ligado a DPoP, sesión revocada o usuario deshabilitado: 401", async () => {
      const bound = await tokenFor(t, a.admin, a.tenant, { dpopJkt: "a".repeat(43) });
      await api(t, bound).get("/v1/admin/tenants").expect(401);
      const revoked = await tokenFor(t, a.admin, a.tenant);
      const session = t.prisma.session.rows.at(-1);
      if (session !== undefined) session.revokedAt = new Date();
      await api(t, revoked).get("/v1/admin/tenants").expect(401);
      const victim = await makeUser(t, a.tenant.id, "victima@example.com");
      const vt = await tokenFor(t, victim, a.tenant);
      await api(t, vt).get("/v1/admin/tenants").expect(403); // miembro sin permisos
      const row = t.prisma.user.rows.find((u) => u.id === victim.id);
      if (row !== undefined) row.status = "disabled";
      await api(t, vt).get("/v1/admin/tenants").expect(401);
    });

    it("miembro sin permisos: 403; el comodín recurso:* cubre sus acciones y solo las suyas", async () => {
      const user = await makeUser(t, a.tenant.id, "sololeer@example.com");
      const role = await makeRole(t, a.tenant.id, "usuarios", ["users:*"]);
      await assign(t, a.tenant.id, user.id, role.id);
      const token = await tokenFor(t, user, a.tenant);
      await api(t, token)
        .get(`${base(a.tenant)}/users`)
        .expect(200);
      await api(t, token)
        .post(`${base(a.tenant)}/users`, { email: "nuevo1@example.com" })
        .expect(201);
      await api(t, token)
        .get(`${base(a.tenant)}/roles`)
        .expect(403);
      await api(t, token).get("/v1/admin/permissions").expect(403);
    });

    it("una asignación vencida deja de valer", async () => {
      const user = await makeUser(t, a.tenant.id, "temporal@example.com");
      const role = await makeRole(t, a.tenant.id, "temporal", ["roles:read"]);
      const until = new Date(t.clock.nowDate().getTime() + 200_000);
      await assign(t, a.tenant.id, user.id, role.id, until);
      const token = await tokenFor(t, user, a.tenant);
      await api(t, token)
        .get(`${base(a.tenant)}/roles`)
        .expect(200);
      t.clock.advanceSeconds(201);
      await api(t, token)
        .get(`${base(a.tenant)}/roles`)
        .expect(403);
    });

    it("una ruta sin permisos declarados se deniega aunque el token sea válido (deny por defecto)", async () => {
      const { Controller, Get } = await import("@nestjs/common");
      @Controller("v1/olvidada")
      class Forgotten {
        @Get()
        x(): string {
          return "x";
        }
      }
      const extra = await createTestApp({ THROTTLE_LIMIT: "5000" }, [Forgotten]);
      try {
        const w = await seedAdminTenant(extra, "gamma");
        const token = await tokenFor(extra, w.admin, w.tenant);
        await api(extra, token).get("/v1/olvidada").expect(403);
      } finally {
        await extra.app.close();
      }
    });

    it("la autenticación por cookie exige CSRF y Origin en métodos no seguros", async () => {
      const cookie = `__Host-gdn_at=${adminToken}`;
      const server = t.app.getHttpServer();
      await request(server).get("/v1/admin/tenants").set("Cookie", cookie).expect(200);
      await request(server)
        .post(`${base(a.tenant)}/users`)
        .set("Cookie", cookie)
        .send({ email: "cookie1@example.com" })
        .expect(403);
      const payload = adminToken.split(".")[1] ?? "";
      const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
        sid: string;
      };
      const csrf = t.app.get(CsrfService).issue(claims.sid);
      await request(server)
        .post(`${base(a.tenant)}/users`)
        .set("Cookie", cookie)
        .set("X-CSRF-Token", csrf)
        .set("Origin", "http://localhost:5174")
        .send({ email: "cookie1@example.com" })
        .expect(201);
      await request(server)
        .post(`${base(a.tenant)}/users`)
        .set("Cookie", cookie)
        .set("X-CSRF-Token", csrf)
        .set("Origin", "https://evil.example.org")
        .send({ email: "cookie2@example.com" })
        .expect(403);
    });
  });

  describe("aislamiento por tenant (anti-BOLA)", () => {
    it("un tenant ajeno o inexistente responden igual: 404", async () => {
      const foreign = await asAdmin()
        .get(`${base(b.tenant)}/users`)
        .expect(404);
      const missing = await asAdmin()
        .get("/v1/admin/tenants/no-existe-0123456789/users")
        .expect(404);
      expect({ ...bodyOf(foreign), traceId: 0 }).toEqual({ ...bodyOf(missing), traceId: 0 });
      await asAdmin().get(base(b.tenant)).expect(404);
      await asAdmin().delete(base(b.tenant)).expect(404);
    });

    it("el listado de tenants solo incluye aquellos de los que se es miembro", async () => {
      const res = await asAdmin().get("/v1/admin/tenants").expect(200);
      expect(items(res).map((x) => x.slug)).toEqual(["alfa"]);
    });

    it("recursos de otro tenant con el id correcto del propio tenant en la ruta: 404", async () => {
      const foreignUser = b.admin.publicId;
      const foreignRole = b.adminRole.publicId;
      const mine = base(a.tenant);
      await asAdmin().get(`${mine}/users/${foreignUser}`).expect(404);
      await asAdmin().patch(`${mine}/users/${foreignUser}`, { displayName: "x" }).expect(404);
      await asAdmin().delete(`${mine}/users/${foreignUser}`).expect(404);
      await asAdmin().get(`${mine}/roles/${foreignRole}`).expect(404);
      const me = a.admin.publicId;
      await asAdmin().put(`${mine}/users/${me}/roles/${foreignRole}`).expect(404);
      await asAdmin().put(`${mine}/users/${foreignUser}/roles/${a.adminRole.publicId}`).expect(404);
      const stillActive = t.prisma.user.rows.find((u) => u.publicId === foreignUser);
      expect(stillActive).toMatchObject({ status: "active", deletedAt: null });
    });

    it("un administrador de otro tenant no puede usar este con su token (y viceversa)", async () => {
      await api(t, adminB)
        .get(`${base(a.tenant)}/users`)
        .expect(404);
      await api(t, adminB)
        .get(`${base(b.tenant)}/users`)
        .expect(200);
    });
  });

  describe("tenants", () => {
    it("crea un tenant con su rol admin y su fuente internal; el creador queda como administrador", async () => {
      const res = await asAdmin()
        .post("/v1/admin/tenants", { slug: "delta", name: "Delta" })
        .expect(201);
      const created = bodyOf(res);
      expect(created).toMatchObject({ slug: "delta", name: "Delta", status: "active" });
      expect(created).not.toHaveProperty("settings");
      const row = t.prisma.tenant.rows.find((x) => x.slug === "delta");
      const hasInternal = t.prisma.identitySource.rows.some(
        (s) => s.tenantId === row?.id && s.kind === "internal",
      );
      expect(hasInternal).toBe(true);
      const list = await asAdmin().get("/v1/admin/tenants").expect(200);
      expect(
        items(list)
          .map((x) => x.slug)
          .sort(),
      ).toEqual(["alfa", "delta"]);
      await asAdmin()
        .get(`/v1/admin/tenants/${String(created.id)}/users`)
        .expect(200);
      await asAdmin().post("/v1/admin/tenants", { slug: "delta", name: "Otra" }).expect(409);
    });

    it("valida la entrada: slug inválido, campos no declarados y nombre vacío son 400", async () => {
      await asAdmin().post("/v1/admin/tenants", { slug: "Mal Slug", name: "x" }).expect(400);
      await asAdmin()
        .post("/v1/admin/tenants", { slug: "ok-slug", name: "x", admin: true })
        .expect(400);
      await asAdmin().post("/v1/admin/tenants", { slug: "ok-slug", name: "" }).expect(400);
    });

    it("actualiza, suspende (deja de ser visible) y elimina", async () => {
      const created = bodyOf(
        await asAdmin().post("/v1/admin/tenants", { slug: "epsilon", name: "E" }).expect(201),
      );
      const path = `/v1/admin/tenants/${String(created.id)}`;
      const renamed = await asAdmin().patch(path, { name: "Épsilon" }).expect(200);
      expect(bodyOf(renamed)).toMatchObject({ name: "Épsilon" });
      await asAdmin().patch(path, { status: "suspended" }).expect(200);
      await asAdmin().get(path).expect(404); // suspendido = invisible
    });

    it("un tenant suspendido solo se puede reactivar o eliminar; el resto sigue siendo 404", async () => {
      const created = bodyOf(
        await asAdmin().post("/v1/admin/tenants", { slug: "theta", name: "T" }).expect(201),
      );
      const path = `/v1/admin/tenants/${String(created.id)}`;
      await asAdmin().patch(path, { status: "suspended" }).expect(200);
      // Otras operaciones: 404 (también un PATCH que mezcla estado y nombre).
      await asAdmin().get(path).expect(404);
      await asAdmin().get(`${path}/users`).expect(404);
      await asAdmin().patch(path, { name: "Otro" }).expect(404);
      await asAdmin().patch(path, { status: "active", name: "Otro" }).expect(404);
      // Reactivar.
      expect(bodyOf(await asAdmin().patch(path, { status: "active" }).expect(200))).toMatchObject({
        status: "active",
        name: "T",
      });
      await asAdmin().get(path).expect(200);
      // Eliminar un suspendido.
      await asAdmin().patch(path, { status: "suspended" }).expect(200);
      await asAdmin().delete(path).expect(204);
      expect(t.prisma.tenant.rows.find((x) => x.slug === "theta")).toMatchObject({
        status: "deleted",
      });
    });

    it("sin tenants:update no se reactiva un suspendido (403)", async () => {
      const created = bodyOf(
        await asAdmin().post("/v1/admin/tenants", { slug: "iota", name: "I" }).expect(201),
      );
      const path = `/v1/admin/tenants/${String(created.id)}`;
      await asAdmin().patch(path, { status: "suspended" }).expect(200);
      const row = t.prisma.tenant.rows.find((x) => x.slug === "iota");
      const user = await makeUser(t, a.tenant.id, "sinupdate@example.com");
      if (row !== undefined) {
        await t.prisma.tenantMembership.create({ data: { tenantId: row.id, userId: user.id } });
      }
      const token = await tokenFor(t, user, a.tenant);
      await api(t, token).patch(path, { status: "active" }).expect(403);
    });

    it("sin tenants:create no se puede crear", async () => {
      const user = await makeUser(t, a.tenant.id, "sincrear@example.com");
      const token = await tokenFor(t, user, a.tenant);
      await api(t, token).post("/v1/admin/tenants", { slug: "zeta", name: "Z" }).expect(403);
    });
  });

  describe("usuarios", () => {
    it("alta con política NIST, sin hashes en la salida, duplicado 409 y paginación por cursor", async () => {
      const users = `${base(a.tenant)}/users`;
      const weak = await asAdmin()
        .post(users, { email: "debil@example.com", password: "corta" })
        .expect(422);
      expect(bodyOf(weak)).toMatchObject({ code: "PASSWORD_POLICY", reasons: ["too_short"] });
      const ok = await asAdmin()
        .post(users, {
          email: " Persona@Example.com ",
          password: "una frase larga y segura 2026",
          displayName: "Persona",
        })
        .expect(201);
      expect(bodyOf(ok)).toMatchObject({
        email: "persona@example.com",
        status: "active",
        displayName: "Persona",
      });
      expect(JSON.stringify(ok.body)).not.toMatch(/argon2|passwordHash|tenantId/);
      await asAdmin().post(users, { email: "persona@example.com" }).expect(409);
      for (const n of [1, 2, 3]) {
        await asAdmin()
          .post(users, { email: `pag${String(n)}@example.com` })
          .expect(201);
      }
      const first = await asAdmin().get(`${users}?limit=2`).expect(200);
      expect(items(first)).toHaveLength(2);
      const cursor = String(bodyOf(first).nextCursor);
      const second = await asAdmin().get(`${users}?limit=2&cursor=${cursor}`).expect(200);
      const ids = [...items(first), ...items(second)].map((u) => u.id);
      expect(new Set(ids).size).toBe(ids.length);
      await asAdmin().get(`${users}?limit=1000`).expect(400);
    });

    it("deshabilitar o borrar revoca sus sesiones; nadie se deshabilita ni se borra a sí mismo", async () => {
      const mine = base(a.tenant);
      const user = await makeUser(t, a.tenant.id, "revocar@example.com");
      const token = await tokenFor(t, user, a.tenant);
      const target = user.publicId;
      await api(t, token).get("/v1/admin/tenants").expect(403);
      await t.prisma.webhookEndpoint.create({
        data: {
          tenantId: a.tenant.id,
          endpointId: "wh_admin",
          name: "Sesiones",
          url: "https://hooks.example.com/in",
          events: ["session.revoked"],
          status: "active",
          deletedAt: null,
        },
      });
      const before = t.prisma.webhookEvent.rows.filter((e) => e.type === "session.revoked").length;
      await asAdmin().patch(`${mine}/users/${target}`, { status: "disabled" }).expect(200);
      await api(t, token).get("/v1/admin/tenants").expect(401);
      const revoked = t.prisma.webhookEvent.rows.filter((e) => e.type === "session.revoked");
      expect(revoked.length).toBeGreaterThan(before);
      expect(
        revoked.slice(before).every((e) => (e.payload as { reason?: string }).reason === "admin"),
      ).toBe(true);
      await asAdmin().delete(`${mine}/users/${target}`).expect(204);
      await asAdmin().get(`${mine}/users/${target}`).expect(404);
      const me = a.admin.publicId;
      await asAdmin().patch(`${mine}/users/${me}`, { status: "disabled" }).expect(409);
      await asAdmin().delete(`${mine}/users/${me}`).expect(409);
    });
  });

  describe("roles, permisos y asignaciones", () => {
    it("CRUD de roles con permisos; los roles de sistema no se tocan; el catálogo se consulta", async () => {
      const roles = `${base(a.tenant)}/roles`;
      const created = bodyOf(
        await asAdmin()
          .post(roles, { name: "soporte", permissions: ["users:read", "roles:read"] })
          .expect(201),
      );
      expect(created).toMatchObject({
        name: "soporte",
        system: false,
        privileged: false,
        permissions: ["roles:read", "users:read"],
      });
      const path = `${roles}/${String(created.id)}`;
      const described = await asAdmin().patch(path, { description: "Soporte" }).expect(200);
      expect(bodyOf(described)).toMatchObject({ description: "Soporte" });
      const narrowed = await asAdmin().put(`${path}/permissions`, { permissions: ["users:read"] });
      expect(narrowed.status).toBe(200);
      expect(bodyOf(narrowed).permissions).toEqual(["users:read"]);
      // un permiso fuera del catálogo: 422 con razón cerrada que lo nombra (y solo a ese)
      const unknown = await asAdmin()
        .put(`${path}/permissions`, { permissions: ["users:read", "inexistente:read", "otro:*"] })
        .expect(422);
      expect(bodyOf(unknown)).toMatchObject({
        code: "ROLE_PERMISSION_INVALID",
        reasons: ["permission.unknown:inexistente:read", "permission.unknown:otro:*"],
      });
      // formato inválido (el DTO lo valida): 400, sin repetir el valor recibido
      const badFormat = await asAdmin()
        .put(`${path}/permissions`, { permissions: ["*:*"] })
        .expect(400);
      expect(JSON.stringify(bodyOf(badFormat))).not.toContain("*:*");
      // en el alta de un rol también
      const rare = await asAdmin()
        .post(roles, { name: "con-permiso-raro", permissions: ["users:leer"] })
        .expect(422);
      expect(bodyOf(rare).reasons).toEqual(["permission.unknown:users:leer"]);
      // el rol no cambió
      expect(bodyOf(await asAdmin().get(path).expect(200)).permissions).toEqual(["users:read"]);
      await asAdmin().post(roles, { name: "soporte" }).expect(409);
      const system = a.adminRole.publicId;
      await asAdmin().patch(`${roles}/${system}`, { name: "x" }).expect(409);
      await asAdmin().delete(`${roles}/${system}`).expect(409);
      await asAdmin().delete(path).expect(204);
      await asAdmin().get(path).expect(404);
      const catalogue = await asAdmin().get("/v1/admin/permissions?limit=100").expect(200);
      expect(items(catalogue).map((p) => p.key)).toEqual(
        expect.arrayContaining(["users:*", "roles:*"]),
      );
      await asAdmin().post("/v1/admin/permissions", { key: "reports:read" }).expect(201);
      await asAdmin().post("/v1/admin/permissions", { key: "reports:read" }).expect(409);
      await asAdmin().post("/v1/admin/permissions", { key: "mal formato" }).expect(400);
    });

    it("anti-escalada: no se concede lo que no se tiene (ni a un rol ni a una persona)", async () => {
      const limited = await makeUser(t, a.tenant.id, "limitado@example.com");
      const role = await makeRole(t, a.tenant.id, "gestor-roles", [
        "roles:create",
        "roles:update",
        "roles:assign",
        "permissions:assign",
        "users:read",
      ]);
      await assign(t, a.tenant.id, limited.id, role.id);
      const mine = api(t, await tokenFor(t, limited, a.tenant));
      const tenant = base(a.tenant);
      await mine.post(`${tenant}/roles`, { name: "ok", permissions: ["users:read"] }).expect(201);
      await mine
        .post(`${tenant}/roles`, { name: "escalada", permissions: ["tenants:delete"] })
        .expect(403);
      const self = limited.publicId;
      await mine.put(`${tenant}/users/${self}/roles/${a.adminRole.publicId}`).expect(403);
      await mine
        .post(`${tenant}/users/${self}/permissions`, { permission: "tenants:delete" })
        .expect(403);
    });

    it("asignación con vencimiento: efectiva hasta expiresAt; fechas pasadas o inválidas son 400", async () => {
      const user = await makeUser(t, a.tenant.id, "asignada@example.com");
      const role = bodyOf(
        await asAdmin()
          .post(`${base(a.tenant)}/roles`, { name: "lector", permissions: ["roles:read"] })
          .expect(201),
      );
      const url = `${base(a.tenant)}/users/${user.publicId}/roles/${String(role.id)}`;
      const past = new Date(t.clock.nowDate().getTime() - 1000).toISOString();
      await asAdmin().put(url, { expiresAt: past }).expect(400);
      await asAdmin().put(url, { expiresAt: "mañana" }).expect(400);
      const when = new Date(t.clock.nowDate().getTime() + 120_000).toISOString();
      const applied = await asAdmin().put(url, { expiresAt: when }).expect(200);
      expect(bodyOf(applied)).toEqual({ status: "applied" });
      const token = await tokenFor(t, user, a.tenant);
      await api(t, token)
        .get(`${base(a.tenant)}/roles`)
        .expect(200);
      t.clock.advanceSeconds(121);
      await api(t, token)
        .get(`${base(a.tenant)}/roles`)
        .expect(403);
      await asAdmin().delete(url).expect(204);
      await asAdmin().delete(url).expect(404);
    });

    it("ABAC: ownerId=self, ipRange y tenantId se evalúan con el PolicyEvaluator", async () => {
      const user = await makeUser(t, a.tenant.id, "abac@example.com");
      const token = await tokenFor(t, user, a.tenant);
      const grants = `${base(a.tenant)}/users/${user.publicId}/permissions`;
      const grant = (conditions: Record<string, unknown> | undefined): request.Test =>
        asAdmin().post(grants, {
          permission: "users:read",
          ...(conditions === undefined ? {} : { conditions }),
        });
      const own = `${base(a.tenant)}/users/${user.publicId}`;
      const other = `${base(a.tenant)}/users/${a.admin.publicId}`;
      await grant({ ownerId: "self" }).expect(201);
      await api(t, token).get(own).expect(200);
      await api(t, token).get(other).expect(403);
      await grant({ ipRange: ["10.0.0.0/8"] }).expect(201); // reemplaza la condición anterior
      await api(t, token).get(own).expect(403);
      await grant({ ipRange: ["127.0.0.0/8", "::1/128"] }).expect(201);
      await api(t, token).get(own).expect(200);
      await grant({ tenantId: "otro-tenant" }).expect(201);
      await api(t, token).get(own).expect(403);
      await grant({ hora: "9-18" }).expect(400);
      await grant({ ipRange: ["no-es-cidr"] }).expect(400);
      await grant(undefined).expect(201);
      await api(t, token).get(other).expect(200);
      const perm = t.prisma.permission.rows.find((p) => p.key === "users:read");
      await asAdmin()
        .delete(`${grants}/${String(perm?.id)}`)
        .expect(204);
      await api(t, token).get(own).expect(403);
    });
  });

  describe("membresías", () => {
    it("un usuario sumado por membresía administra el tenant mientras dure; quitarla limpia sus roles", async () => {
      const mineB = base(b.tenant);
      const guest = await makeUser(t, b.tenant.id, "invitada@beta.example.com");
      const guestId = guest.publicId;
      // alfa no ve a la invitada (no comparte su tenant de origen): 404; y alfa no ve a beta
      await asAdmin()
        .put(`${base(a.tenant)}/memberships/${guestId}`)
        .expect(404);
      await asAdmin().put(`${mineB}/memberships/${guestId}`).expect(404);
      await t.prisma.tenantMembership.deleteMany({
        where: { tenantId: b.tenant.id, userId: guest.id },
      });
      await api(t, adminB).put(`${mineB}/memberships/${guestId}`).expect(204);
      await api(t, adminB).put(`${mineB}/memberships/${guestId}`).expect(204); // idempotente
      const role = await makeRole(t, b.tenant.id, "soporte-beta", ["users:read"]);
      await api(t, adminB).put(`${mineB}/users/${guestId}/roles/${role.publicId}`).expect(200);
      const token = await tokenFor(t, guest, b.tenant);
      await api(t, token).get(`${mineB}/users`).expect(200);
      const list = await api(t, adminB).get(`${mineB}/memberships`).expect(200);
      expect(items(list).map((m) => m.email)).toContain("invitada@beta.example.com");
      await api(t, adminB).delete(`${mineB}/memberships/${guestId}`).expect(204);
      await api(t, token).get(`${mineB}/users`).expect(404); // sin membresía el tenant no existe
      const leftovers = t.prisma.userRole.rows.filter(
        (r) => r.userId === guest.id && r.tenantId === b.tenant.id,
      );
      expect(leftovers).toHaveLength(0);
      const selfRemoval = `${mineB}/memberships/${b.admin.publicId}`;
      await api(t, adminB).delete(selfRemoval).expect(409); // nadie se quita a sí mismo
    });

    it("un miembro de dos tenants opera con su rol en cada uno (y solo ahí)", async () => {
      const dual = await makeUser(t, a.tenant.id, "dual@example.com");
      await t.prisma.tenantMembership.create({ data: { tenantId: b.tenant.id, userId: dual.id } });
      const roleA = await makeRole(t, a.tenant.id, "dual-a", ["users:read"]);
      await assign(t, a.tenant.id, dual.id, roleA.id);
      const token = await tokenFor(t, dual, a.tenant);
      await api(t, token)
        .get(`${base(a.tenant)}/users`)
        .expect(200);
      await api(t, token)
        .get(`${base(b.tenant)}/users`)
        .expect(403); // miembro de beta, sin rol allí
    });
  });

  describe("fuentes de identidad y rulesets JIT", () => {
    const sources = (): string => `${base(a.tenant)}/identity-sources`;

    it("remote_verifier: genera la clave compartida y la muestra una sola vez; nada secreto en lecturas ni en la base", async () => {
      const res = await asAdmin()
        .post(sources(), {
          kind: "remote_verifier",
          name: "integrador",
          config: { url: "https://verifier.example.com/auth" },
        })
        .expect(201);
      const created = bodyOf(res);
      expect(typeof created.secret).toBe("string");
      expect(created).toMatchObject({ kind: "remote_verifier", hasSecret: true });
      const read = await asAdmin()
        .get(`${sources()}/${String(created.id)}`)
        .expect(200);
      expect(JSON.stringify(read.body)).not.toContain(String(created.secret));
      expect(bodyOf(read)).not.toHaveProperty("secret");
      expect(JSON.stringify(t.prisma.identitySource.rows)).not.toContain(String(created.secret));
      const patched = await asAdmin()
        .patch(`${sources()}/${String(created.id)}`, { rotateSecret: true })
        .expect(200);
      expect(bodyOf(patched).secret).not.toBe(created.secret);
    });

    it("valida la config por tipo: hosts fuera de la allowlist (SSRF), claves secretas en la config y campos faltantes", async () => {
      const ssrf = await asAdmin()
        .post(sources(), {
          kind: "remote_verifier",
          name: "ssrf",
          config: { url: "http://169.254.169.254/latest" },
        })
        .expect(422);
      expect(bodyOf(ssrf)).toMatchObject({ code: "SOURCE_CONFIG", reasons: ["config.url"] });
      const ldapConfig = { url: "ldap://ldap.example.com", baseDn: "dc=example,dc=com" };
      const leaky = await asAdmin()
        .post(sources(), {
          kind: "ldap",
          name: "ldap1",
          secret: "bind-pass-0001",
          config: { ...ldapConfig, bindDn: "cn=svc", bindPassword: "x" },
        })
        .expect(422);
      expect(bodyOf(leaky).reasons).toContain("config.bindPassword");
      await asAdmin()
        .post(sources(), {
          kind: "ldap",
          name: "ldap2",
          config: { ...ldapConfig, bindDn: "cn=svc" },
        })
        .expect(422); // bindDn sin secreto
      await asAdmin()
        .post(sources(), {
          kind: "oidc_federation",
          name: "oidc0",
          config: { issuer: "https://idp.example.com" },
        })
        .expect(422);
      const oidc = await asAdmin()
        .post(sources(), {
          kind: "oidc_federation",
          name: "oidc1",
          secret: "idp-secret",
          config: {
            issuer: "https://idp.example.com",
            authorizationEndpoint: "https://idp.example.com/authorize",
            tokenEndpoint: "https://idp.example.com/token",
            jwksUri: "https://idp.example.com/jwks",
            clientId: "guardian",
          },
        })
        .expect(201);
      expect(bodyOf(oidc)).not.toHaveProperty("secret");
      expect(JSON.stringify(oidc.body)).not.toContain("idp-secret");
    });

    it("rulesets: regex con RE2 validada al guardar, operadores, aislamiento por fuente y borrado lógico en cascada", async () => {
      const source = bodyOf(
        await asAdmin().post(sources(), { kind: "internal", name: "con-reglas" }).expect(201),
      );
      const sourceRow = t.prisma.identitySource.rows.find((s) => s.publicId === source.id);
      const rules = `${sources()}/${String(source.id)}/rules`;
      const allow = bodyOf(
        await asAdmin()
          .post(rules, {
            effect: "allow",
            field: "domain",
            operator: "equals",
            pattern: "example.com",
            priority: 10,
          })
          .expect(201),
      );
      await asAdmin()
        .post(rules, { effect: "deny", field: "email", operator: "glob", pattern: "root@*" })
        .expect(201);
      const regexRule = { effect: "allow", field: "email", operator: "regex" };
      await asAdmin()
        .post(rules, { ...regexRule, pattern: "[a-z]+@example\\.org" })
        .expect(201);
      const lookahead = await asAdmin()
        .post(rules, { ...regexRule, pattern: "(?=a)b" })
        .expect(422);
      expect(bodyOf(lookahead)).toMatchObject({ code: "RULE_PATTERN" });
      await asAdmin()
        .post(rules, { ...regexRule, pattern: "(a)\\1" })
        .expect(422);
      await asAdmin()
        .post(rules, { ...regexRule, operator: "equals", pattern: "x", extra: 1 })
        .expect(400);
      expect(items(await asAdmin().get(rules).expect(200))).toHaveLength(3);
      const bad = await asAdmin()
        .patch(`${rules}/${String(allow.id)}`, { operator: "regex", pattern: "(?=x)" })
        .expect(422);
      expect(bodyOf(bad).code).toBe("RULE_PATTERN");
      await asAdmin()
        .patch(`${rules}/${String(allow.id)}`, { enabled: false })
        .expect(200);
      // una regla de otra fuente es 404
      const other = bodyOf(
        await asAdmin().post(sources(), { kind: "internal", name: "otra" }).expect(201),
      );
      await asAdmin()
        .patch(`${sources()}/${String(other.id)}/rules/${String(allow.id)}`, { enabled: true })
        .expect(404);
      await asAdmin()
        .delete(`${sources()}/${String(source.id)}`)
        .expect(204);
      const orphans = t.prisma.identitySourceRule.rows.filter(
        (r) => r.identitySourceId === sourceRow?.id,
      );
      expect(sourceRow).toBeDefined();
      // borrado lógico en cascada: las reglas quedan inhabilitadas y con deletedAt
      expect(orphans).toHaveLength(3);
      expect(orphans.every((r) => r.deletedAt instanceof Date && r.enabled === false)).toBe(true);
      expect(t.prisma.identitySource.rows.find((r) => r.id === sourceRow?.id)).toMatchObject({
        enabled: false,
      });
      await asAdmin()
        .get(`${sources()}/${String(source.id)}`)
        .expect(404);
    });

    it("las fuentes de otro tenant son 404 y no se pueden leer, editar ni borrar", async () => {
      const foreign = bodyOf(
        await api(t, adminB)
          .post(`${base(b.tenant)}/identity-sources`, { kind: "internal", name: "interna-b" })
          .expect(201),
      );
      const path = `${sources()}/${String(foreign.id)}`;
      await asAdmin().get(path).expect(404);
      await asAdmin().patch(path, { enabled: false }).expect(404);
      await asAdmin().delete(path).expect(404);
      await asAdmin().get(`${path}/rules`).expect(404);
    });
  });

  describe("auditoría", () => {
    it("los cambios y los accesos denegados quedan en la cadena de auditoría, sin PII ni secretos", async () => {
      const events = t.prisma.auditEvent.rows;
      const actions = events.map((e) => e.action);
      expect(actions).toEqual(
        expect.arrayContaining(["admin.tenants.create", "admin.users.create", "admin.access"]),
      );
      const denied = events.filter((e) => e.action === "admin.access");
      expect(denied.every((e) => e.outcome === "denied")).toBe(true);
      expect(JSON.stringify(events)).not.toMatch(/@example\.com|password|secret/i);
      const scope = `tenant:${a.tenant.publicId}`;
      const verified = await t.app.get(AuditService).verifyScope(scope);
      expect(verified.length).toBeGreaterThan(0);
    });
  });
});
