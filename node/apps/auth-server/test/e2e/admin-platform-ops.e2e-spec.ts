// Operaciones de administración restantes (e2e, sin base): webhooks con secreto de firma rotable,
// claves de firma (listar, rotar con pre-publicación y retirar), purga bajo demanda, política de
// doble control por tenant y GET del branding de plataforma. Todo con permisos propios: un
// administrador de tenant NO controla recursos globales.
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
import { bodyOf, jwksKeysOf, type JsonObject } from "../support/http";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import {
  WebhookSignerService,
  webhookSigningId,
} from "../../src/modules/api-clients/webhook-signer.service";
import { SigningKeysService } from "../../src/modules/signing-keys/signing-keys.service";
import request from "supertest";

const HOOK = "https://hooks.example.com/in";

describe("operaciones de administración restantes (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  let opUser: Awaited<ReturnType<typeof makeUser>>;
  const tp = (x: AdminTenant): string => `/v1/admin/tenants/${x.tenant.publicId}`;

  async function login(): Promise<void> {
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    operator = api(t, await tokenFor(t, opUser, a.tenant));
  }

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      OUTBOUND_ALLOWED_HOSTS: "hooks.example.com",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    opUser = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(
      t,
      a.tenant.id,
      opUser.id,
      (await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS)).id,
    );
  });
  beforeEach(login);
  afterAll(async () => {
    await t.app.close();
  });

  describe("webhooks", () => {
    const hook = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
      name: "Eventos",
      url: HOOK,
      events: ["user.updated", "user.created"],
      ...over,
    });

    it("validación: host fuera de la allowlist, http, query, eventos y reintentos inválidos dan 422", async () => {
      for (const [over, reason] of [
        [{ url: "https://otro.example.org/x" }, "url.host"],
        [{ url: "http://hooks.example.com/in" }, "url.scheme"],
        [{ url: "https://hooks.example.com/in?token=1" }, "url.query"],
        [{ url: "no es una url" }, "url.format"],
        [{ url: "https://u:p@hooks.example.com/in" }, "url.format"],
        [{ events: [] }, "events"],
        [{ events: ["MAL"] }, "events"],
        [{ events: ["a.b", "a.b"] }, "events"],
        [{ maxRetries: 50 }, "maxRetries"],
        [{ backoffBaseMs: 5 }, "backoffBaseMs"],
        [{ backoffBaseMs: 1000, backoffMaxMs: 500 }, "backoffMaxMs"],
      ] as const) {
        const res = await admin.post(`${tp(a)}/webhooks`, hook(over)).expect(422);
        expect(bodyOf(res).reasons).toContain(reason);
      }
    });

    it("alta: la clave de firma viaja UNA vez, es la que deriva el servidor y no queda en lecturas ni filas", async () => {
      const res = await admin.post(`${tp(a)}/webhooks`, hook()).expect(201);
      const body = bodyOf(res);
      const key = body.signingKey as JsonObject;
      const row = t.prisma.webhookEndpoint.rows.at(-1);
      expect(key.kid).toBe(`v1.${String(row?.endpointId)}`);
      const expected = t.app
        .get(WebhookSignerService)
        .registrationKey(a.tenant.publicId, String(row?.endpointId));
      expect(key.key).toBe(expected.key);
      expect(key.generation).toBe(1);
      expect(JSON.stringify(row)).not.toContain(String(key.key));
      for (const read of [
        await admin.get(`${tp(a)}/webhooks/${String(body.id)}`).expect(200),
        await admin.get(`${tp(a)}/webhooks`).expect(200),
      ]) {
        expect(JSON.stringify(read.body)).not.toContain(String(key.key));
        expect(JSON.stringify(read.body)).not.toContain("signingKey");
      }
      expect(JSON.stringify(t.prisma.auditEvent.rows)).not.toContain(String(key.key));
    });

    it("rotar el secreto cambia la clave (otra generación) y las entregas se firman con la nueva", async () => {
      const created = bodyOf(
        await admin.post(`${tp(a)}/webhooks`, hook({ name: "Rota" })).expect(201),
      );
      const id = `${tp(a)}/webhooks/${String(created.id)}`;
      const first = (created.signingKey as JsonObject).key;
      const rotated = bodyOf(await admin.post(`${id}/rotate-secret`).expect(200));
      const next = rotated.signingKey as JsonObject;
      expect(next.generation).toBe(2);
      expect(next.key).not.toBe(first);
      const row = t.prisma.webhookEndpoint.rows.find((r) => r.publicId === created.id);
      expect(row?.secretGeneration).toBe(2);
      expect(next.kid).toBe(`v1.${webhookSigningId(String(row?.endpointId), 2)}`);
      // la entrega usa la generación vigente
      const signer = t.app.get(WebhookSignerService);
      const spy = vi
        .spyOn(signer, "deliverWithRetry")
        .mockResolvedValue({ ok: true, attempts: 1, status: 200 });
      await signer.deliverToEndpoint(
        row as unknown as Parameters<WebhookSignerService["deliverToEndpoint"]>[0],
        a.tenant.publicId,
        "user.updated",
        {},
      );
      expect(spy.mock.calls[0]?.[0].endpointId).toBe(webhookSigningId(String(row?.endpointId), 2));
      spy.mockRestore();
    });

    it("estado, borrado lógico y restore (el restore rota el secreto y deja el webhook inhabilitado); anti-BOLA", async () => {
      const c = bodyOf(await admin.post(`${tp(a)}/webhooks`, hook({ name: "Vida" })).expect(201));
      const id = `${tp(a)}/webhooks/${String(c.id)}`;
      await other.get(`${tp(b)}/webhooks/${String(c.id)}`).expect(404);
      await other.post(`${tp(b)}/webhooks/${String(c.id)}/rotate-secret`).expect(404);
      expect(
        bodyOf(await admin.patch(`${id}/status`, { status: "paused" }).expect(200)).status,
      ).toBe("paused");
      await admin.patch(`${id}/status`, { status: "x" }).expect(400);
      const upd = bodyOf(
        await admin.patch(id, { url: "https://hooks.example.com/otro" }).expect(200),
      );
      expect(upd.url).toBe("https://hooks.example.com/otro");
      await admin.patch(id, { url: "https://nope.example.org/x" }).expect(422);
      await admin.delete(id).expect(204);
      await admin.get(id).expect(404);
      const listed = (r: { body: unknown }): unknown[] =>
        (bodyOf(r).items as JsonObject[]).map((i) => i.id);
      expect(listed(await admin.get(`${tp(a)}/webhooks`))).not.toContain(c.id);
      expect(listed(await admin.get(`${tp(a)}/webhooks?includeDeleted=true`))).toContain(c.id);
      const back = bodyOf(await admin.post(`${id}/restore`).expect(200));
      expect(back).toMatchObject({ status: "disabled", deletedAt: null, secretGeneration: 2 });
      expect((back.signingKey as JsonObject).generation).toBe(2);
      await admin.post(`${id}/restore`).expect(409);
      const actions = t.prisma.auditEvent.rows.map((r) => String(r.action));
      for (const verb of ["create", "update", "disable", "delete", "restore", "rotate-secret"]) {
        expect(actions).toContain(`admin.webhooks.${verb}`);
      }
    });
  });

  describe("claves de firma (recurso de plataforma)", () => {
    const KEYS = "/v1/admin/signing-keys";
    const jwksKids = async (): Promise<string[]> =>
      jwksKeysOf(
        await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200),
      ).map((k) => String(k.kid));

    it("un administrador de tenant no las ve ni las toca (403); el operador de plataforma sí", async () => {
      await admin.get(KEYS).expect(403);
      await admin.post(`${KEYS}/rotate`).expect(403);
      await admin.post(`${KEYS}/x/retire`).expect(403);
      const list = bodyOf(await operator.get(KEYS).expect(200)).items as JsonObject[];
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ state: "active", published: true });
    });

    it("rotar pre-publica una pendiente (en la JWKS, sin firmar) y no devuelve material privado", async () => {
      const [activeKid] = await jwksKids();
      const res = await operator.post(`${KEYS}/rotate`).expect(202);
      const body = bodyOf(res);
      expect(body).toMatchObject({ state: "pending", published: true });
      expect(JSON.stringify(res.body)).not.toMatch(/gkb1|privateKey|"d"/);
      expect(await jwksKids()).toContain(String(body.kid));
      const items = bodyOf(await operator.get(KEYS).expect(200)).items as JsonObject[];
      expect(items.map((i) => i.state).sort()).toEqual(["active", "pending"]);
      expect(JSON.stringify(items)).not.toMatch(/gkb1|privateKeyBlock/);
      // una sola pendiente a la vez; la activa no se retira
      await operator.post(`${KEYS}/rotate`).expect(409);
      await operator.post(`${KEYS}/${String(activeKid)}/retire`).expect(409);
      await operator.post(`${KEYS}/no-existe/retire`).expect(404);
      // cancelar la pendiente la saca de la JWKS
      await operator.post(`${KEYS}/${String(body.kid)}/retire`).expect(204);
      expect(await jwksKids()).toEqual([activeKid]);
      await operator.post(`${KEYS}/${String(body.kid)}/retire`).expect(409); // ya retirada
    });

    it("rotación completa: la pendiente se activa pasado el margen y la vieja se retira antes de tiempo bajo pedido", async () => {
      const oldKid = (await jwksKids())[0];
      const pending = bodyOf(await operator.post(`${KEYS}/rotate`).expect(202));
      t.clock.advanceSeconds(2 * 300 + 60);
      expect(await t.app.get(SigningKeysService).rotateIfDue()).toBe("rotated");
      await login();
      expect(new Set(await jwksKids())).toEqual(new Set([String(oldKid), String(pending.kid)]));
      const items = bodyOf(await operator.get(KEYS).expect(200)).items as JsonObject[];
      expect(items.find((i) => i.kid === oldKid)).toMatchObject({
        state: "retired",
        published: true,
      });
      await operator.post(`${KEYS}/${String(oldKid)}/retire`).expect(204); // retiro anticipado
      expect(await jwksKids()).toEqual([String(pending.kid)]);
      await operator.post(`${KEYS}/${String(oldKid)}/retire`).expect(409);
      const actions = t.prisma.auditEvent.rows.map((r) => String(r.action));
      expect(actions).toContain("admin.signing-keys.rotate");
      expect(actions).toContain("admin.signing-keys.retire");
    });

    it("exige step-up MFA para rotar y retirar", async () => {
      const weak = api(t, await tokenFor(t, opUser, a.tenant, { acr: "urn:guardian:acr:1" }));
      expect((await weak.post(`${KEYS}/rotate`).expect(401)).headers["www-authenticate"]).toContain(
        "insufficient_user_authentication",
      );
      await weak.post(`${KEYS}/x/retire`).expect(401);
    });
  });

  describe("purga bajo demanda", () => {
    it("solo el operador de plataforma (con step-up); devuelve conteos, es idempotente y queda auditada", async () => {
      await admin.post("/v1/admin/maintenance/purge").expect(403);
      const weak = api(t, await tokenFor(t, opUser, a.tenant, { acr: "urn:guardian:acr:1" }));
      await weak.post("/v1/admin/maintenance/purge").expect(401);
      await t.prisma.jtiRecord.create({
        data: { scope: "z", jti: "viejo", expiresAt: new Date(t.clock.nowDate().getTime() - 5000) },
      });
      const res = bodyOf(await operator.post("/v1/admin/maintenance/purge").expect(200));
      expect(res).toMatchObject({ purged: true });
      expect((res.counts as JsonObject).jtiRecord).toBe(1);
      const again = bodyOf(await operator.post("/v1/admin/maintenance/purge").expect(200));
      expect(
        Object.values(again.counts as JsonObject).reduce((x, y) => Number(x) + Number(y), 0),
      ).toBe(0);
      const ev = t.prisma.auditEvent.rows.filter((r) => r.action === "admin.maintenance.purge");
      expect(ev).toHaveLength(2);
      expect(ev[0]).toMatchObject({ code: "PURGE_REQUESTED" });
      expect(ev[0]?.detail).toMatchObject({ purged: true, total: 1 });
    });
  });

  describe("política de doble control por tenant", () => {
    const POLICY = (x: AdminTenant): string => `${tp(x)}/maker-checker/policy`;

    it("por defecto sigue el entorno; PUT la fija por tenant y GET refleja las acciones", async () => {
      const before = bodyOf(await admin.get(POLICY(a)).expect(200));
      expect(before).toMatchObject({ enabled: false, source: "environment" });
      expect(before.available).toEqual(
        expect.arrayContaining(["tenant.create", "role.assign", "permission.grant"]),
      );
      expect(before.mandatory).toEqual(["master-key.rotate", "master-key.retire"]);
      const put = bodyOf(
        await admin.put(POLICY(a), { enabled: true, actions: ["role.assign"] }).expect(200),
      );
      expect(put).toMatchObject({ enabled: true, source: "tenant", actions: ["role.assign"] });
      expect(bodyOf(await admin.get(POLICY(a)).expect(200))).toMatchObject({
        actions: ["role.assign"],
      });
      // el otro tenant no cambia
      expect(bodyOf(await other.get(POLICY(b)).expect(200))).toMatchObject({
        source: "environment",
      });
      // lo ausente vuelve al entorno
      const reset = bodyOf(await admin.put(POLICY(a), {}).expect(200));
      expect(reset).toMatchObject({ enabled: false, source: "environment" });
      expect(reset.actions).toHaveLength(5);
      await admin.put(POLICY(a), { enabled: true }).expect(200);
    });

    it("acciones desconocidas o repetidas dan 422; las obligatorias de master key no se pueden configurar", async () => {
      for (const actions of [
        ["inventada.accion"],
        ["role.assign", "role.assign"],
        ["master-key.rotate"],
      ]) {
        const res = await admin.put(POLICY(a), { actions }).expect(422);
        expect(bodyOf(res).reasons).toContain("actions");
      }
      await admin.put(POLICY(a), { enabled: "si" }).expect(400);
      await admin.put(POLICY(a), { otro: 1 }).expect(400);
    });

    it("el cambio exige maker-checker:configure y step-up, y queda auditado", async () => {
      const reader = await makeUser(t, a.tenant.id, "lector@alfa.example.com");
      await assign(
        t,
        a.tenant.id,
        reader.id,
        (await makeRole(t, a.tenant.id, "lector-mc", ["maker-checker:read"])).id,
      );
      const r = api(t, await tokenFor(t, reader, a.tenant));
      await r.get(POLICY(a)).expect(200);
      await r.put(POLICY(a), { enabled: false }).expect(403);
      const weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: "urn:guardian:acr:1" }));
      await weak.put(POLICY(a), { enabled: false }).expect(401);
      await other.get(POLICY(a)).expect(404); // el tenant ajeno no existe para este usuario
      expect(t.prisma.auditEvent.rows.map((x) => x.action)).toContain("admin.maker-checker.policy");
    });

    it("la política decide: con role.assign fuera de la lista un rol privilegiado se asigna directo; dentro de la lista queda pendiente", async () => {
      const roleUrl = (u: Row): string =>
        `${tp(a)}/users/${u.publicId}/roles/${a.adminRole.publicId}`;
      await admin.put(POLICY(a), { enabled: true, actions: ["tenant.create"] }).expect(200);
      const direct = await makeUser(t, a.tenant.id, "directo@alfa.example.com");
      await admin.put(roleUrl(direct)).expect(200);
      expect(t.prisma.userRole.rows.some((r) => r.userId === direct.id)).toBe(true);
      await admin.put(POLICY(a), { enabled: true, actions: ["role.assign"] }).expect(200);
      const gated = await makeUser(t, a.tenant.id, "pendiente@alfa.example.com");
      const res = await admin.put(roleUrl(gated)).expect(202);
      expect(bodyOf(res)).toMatchObject({ status: "pending" });
      expect(t.prisma.userRole.rows.some((r) => r.userId === gated.id)).toBe(false);
      await admin.put(POLICY(a), { enabled: false }).expect(200);
      const off = await makeUser(t, a.tenant.id, "apagado@alfa.example.com");
      await admin.put(roleUrl(off)).expect(200);
    });
  });

  describe("branding de plataforma (lectura administrativa)", () => {
    it("GET /v1/admin/platform/branding exige platform-settings:read y devuelve el documento guardado", async () => {
      await admin.get("/v1/admin/platform/branding").expect(403);
      expect(bodyOf(await operator.get("/v1/admin/platform/branding").expect(200))).toEqual({});
      await operator.put("/v1/admin/platform/branding", { radius: 4 }).expect(200);
      expect(bodyOf(await operator.get("/v1/admin/platform/branding").expect(200))).toMatchObject({
        radius: 4,
      });
    });
  });
});
