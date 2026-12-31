// Atributos extensibles (oleada 22, e2e sin base): definiciones por tenant y entidad, validación
// estricta en el servidor (claves no declaradas, tipos, topes, prototipo, anidamiento), autoservicio
// (`/v1/me`), alta pública, claims bajo el namespace `ext`, eventos de webhook y reglas `map`.
import request from "supertest";
import {
  api,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import { LOGIN_UI_ORIGIN } from "../support/oauth-fixtures";
import { TokenIssuerService } from "../../src/modules/tokens/token-issuer.service";
import { IdentityMappingService } from "../../src/modules/jit/identity-mapping.service";

const label = { es: "Etiqueta", en: "Label", pt: "Rótulo" };
const def = (over: Record<string, unknown>): Record<string, unknown> => ({
  entity: "user",
  label,
  type: "string",
  ...over,
});

describe("atributos extensibles (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let limited: ReturnType<typeof api>;
  const tp = (x: AdminTenant): string => `/v1/admin/tenants/${x.tenant.publicId}`;
  const defs = (): string => `${tp(a)}/attribute-definitions`;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      GUARDIAN_MAPPED_CLAIMS_ALLOWED: "dept,level,tags,roles",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    const reader = await makeUser(t, a.tenant.id, "lector@alfa.example.com");
    const role = await makeRole(t, a.tenant.id, "lector", ["attributes:read", "users:read"]);
    await t.prisma.userRole.create({
      data: { userId: reader.id, roleId: role.id, tenantId: a.tenant.id, expiresAt: null },
    });
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    limited = api(t, await tokenFor(t, reader, a.tenant));
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: a.tenant.id,
        endpointId: "wh_attrs",
        name: "attrs",
        url: "https://hooks.example.com/in",
        events: ["user.*", "membership.*", "role.*"],
      },
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  async function define(over: Record<string, unknown>): Promise<JsonObject> {
    return bodyOf(await admin.post(defs(), def(over)).expect(201));
  }

  describe("definiciones", () => {
    it("crea, lee, edita, borra y restaura una definición (con permisos separados)", async () => {
      const created = await define({ key: "department", maxLength: 40, required: false });
      expect(created).toMatchObject({
        entity: "user",
        key: "department",
        type: "string",
        editableBy: "admin",
        pii: false,
        maxLength: 40,
      });
      const id = String(created.id);
      await limited.get(`${defs()}/${id}`).expect(200);
      await limited.post(defs(), def({ key: "nope1" })).expect(403);
      const updated = bodyOf(
        await admin.patch(`${defs()}/${id}`, { pii: true, maxLength: 60 }).expect(200),
      );
      expect(updated).toMatchObject({ pii: true, maxLength: 60, key: "department" });
      // entity, key y type son inmutables: el DTO los rechaza.
      await admin.patch(`${defs()}/${id}`, { key: "otra" }).expect(400);
      await admin.patch(`${defs()}/${id}`, { type: "integer" }).expect(400);
      await admin.delete(`${defs()}/${id}`).expect(204);
      const list = bodyOf(await admin.get(defs()).expect(200));
      expect((list.items as JsonObject[]).some((d) => d.id === id)).toBe(false);
      // Con la baja la clave queda libre; restaurar choca si otra la ocupa.
      const again = await define({ key: "department" });
      await admin.post(`${defs()}/${id}/restore`).expect(409);
      await admin.delete(`${defs()}/${String(again.id)}`).expect(204);
      await admin.post(`${defs()}/${id}/restore`).expect(200);
      await admin.post(`${defs()}/${id}/restore`).expect(409);
    });

    it("es 422 con razones cerradas y no repite valores", async () => {
      const bad = bodyOf(
        await admin
          .post(defs(), def({ key: "constructor", label: { es: "x", en: "y" }, pattern: "(?=a)" }))
          .expect(422),
      );
      expect(bad.code).toBe("ATTRIBUTE_INVALID");
      expect(bad.reasons).toEqual(expect.arrayContaining(["key.reserved", "label.pt", "pattern"]));
      const claim = bodyOf(
        await admin
          .post(defs(), def({ key: "c1", claim: { name: "inventado", scope: "profile" } }))
          .expect(422),
      );
      expect(claim.reasons).toEqual(["claim.name.notAllowed"]);
      const reserved = bodyOf(
        await admin
          .post(defs(), def({ key: "c2", claim: { name: "ext", scope: "profile" } }))
          .expect(422),
      );
      expect(reserved.reasons).toEqual(["claim.name"]);
      await admin
        .post(defs(), def({ key: "c3", editableBy: "self", entity: "tenant" }))
        .expect(422);
    });

    it("tope de 50 campos por entidad y tenant, y aislamiento entre tenants", async () => {
      for (let i = 0; i < 50; i += 1) {
        await admin
          .post(defs(), def({ entity: "role", key: `campo_${String(i)}`, type: "boolean" }))
          .expect(201);
      }
      const over = bodyOf(
        await admin
          .post(defs(), def({ entity: "role", key: "uno_mas", type: "boolean" }))
          .expect(422),
      );
      expect(over.reasons).toEqual(["attributes.tooMany"]);
      // otro tenant: sus definiciones son aparte y no ve las ajenas
      const theirs = bodyOf(await other.get(`${tp(b)}/attribute-definitions`).expect(200));
      expect(theirs.items).toEqual([]);
      const mine = bodyOf(await admin.get(defs())).items as JsonObject[];
      const id = String(mine[0]?.id);
      await other.get(`${tp(b)}/attribute-definitions/${id}`).expect(404);
      await other.delete(`${tp(b)}/attribute-definitions/${id}`).expect(404);
    });
  });

  describe("usuarios", () => {
    let seq = 0;
    const user = (attributes: unknown): Promise<request.Response> => {
      seq += 1;
      return admin.post(`${tp(a)}/users`, {
        email: `u${String(seq)}@alfa.example.com`,
        attributes,
      });
    };

    beforeAll(async () => {
      await define({ key: "area", required: true, maxLength: 20, pattern: "[a-z]+" });
      await define({ key: "edad", type: "integer", min: 0, max: 130 });
      await define({ key: "tier", type: "enum", options: ["free", "pro"], defaultValue: "free" });
      await define({ key: "tags", type: "string_list", maxLength: 10 });
      await define({ key: "doc", pii: true });
      await define({ key: "nick", editableBy: "self", maxLength: 12 });
    });

    it("guarda lo válido, aplica defaults y lo devuelve en alta, lectura y listado", async () => {
      const res = await user({ area: "ventas", edad: 33, tags: ["a", "b"] }).then((r) => {
        expect(r.status).toBe(201);
        return bodyOf(r);
      });
      expect(res.attributes).toEqual({ area: "ventas", edad: 33, tags: ["a", "b"], tier: "free" });
      const got = bodyOf(await admin.get(`${tp(a)}/users/${String(res.id)}`).expect(200));
      expect(got.attributes).toEqual(res.attributes);
      const list = bodyOf(await admin.get(`${tp(a)}/users`).expect(200));
      expect((list.items as JsonObject[]).some((u) => u.id === res.id)).toBe(true);
    });

    it.each([
      [{ area: "ventas", otra: 1 }, "otra.unknown"],
      [{ area: 5 }, "area.type"],
      [{ area: "Ventas" }, "area.pattern"],
      [{ area: "a".repeat(21) }, "area.maxLength"],
      [{ area: "ok", edad: "33" }, "edad.type"],
      [{ area: "ok", edad: 1.5 }, "edad.type"],
      [{ area: "ok", edad: 999 }, "edad.max"],
      [{ area: "ok", tier: "gold" }, "tier.option"],
      [{ area: "ok", tags: "a" }, "tags.type"],
      [{ area: "ok", tags: [{ x: 1 }] }, "tags.type"],
      [{ area: "ok", doc: { n: { m: 1 } } }, "doc.type"],
      [{}, "area.required"],
    ])("rechaza %j con %s (422)", async (attrs, reason) => {
      const r = await user(attrs);
      expect(r.status).toBe(422);
      expect(bodyOf(r)).toMatchObject({ code: "ATTRIBUTES_INVALID" });
      expect(bodyOf(r).reasons).toContain(reason);
    });

    it("no se contamina el prototipo con __proto__, constructor ni prototype", async () => {
      for (const payload of [
        '{"email":"pp1@alfa.example.com","attributes":{"__proto__":{"polluted":true},"area":"ok"}}',
        '{"email":"pp2@alfa.example.com","attributes":{"constructor":{"prototype":{"polluted":true}},"area":"ok"}}',
        '{"email":"pp3@alfa.example.com","attributes":{"prototype":"x","area":"ok"}}',
      ]) {
        const tok = await tokenFor(t, a.admin, a.tenant);
        const r = await request(t.app.getHttpServer())
          .post(`${tp(a)}/users`)
          .set("Authorization", `Bearer ${tok}`)
          .set("Content-Type", "application/json")
          .send(payload);
        // rechazado (422) o descartada la clave maliciosa (nunca queda en la fila ni en Object.prototype)
        expect([201, 422]).toContain(r.status);
        if (r.status === 201) {
          expect(bodyOf(r).attributes).not.toHaveProperty("polluted");
          expect(Object.keys(bodyOf(r).attributes as object)).not.toContain("constructor");
        }
        expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      }
      const stored = t.prisma.user.rows.flatMap((u) => Object.keys(u.attributes as object));
      expect(stored).not.toContain("__proto__");
      expect(stored).not.toContain("constructor");
      expect(stored).not.toContain("prototype");
    });

    it("rechaza una fila de más de 4 KiB y los textos de más de 1000 caracteres", async () => {
      for (let i = 0; i < 5; i += 1) await define({ key: `largo_${String(i)}`, maxLength: 1000 });
      const big: Record<string, unknown> = { area: "ok" };
      for (let i = 0; i < 5; i += 1) big[`largo_${String(i)}`] = "x".repeat(900);
      const r = await user(big);
      expect(r.status).toBe(422);
      expect(bodyOf(r).reasons).toEqual(["attributes.tooLarge"]);
      const long = await user({ area: "ok", largo_0: "x".repeat(1001) });
      expect(bodyOf(long).reasons).toEqual(["largo_0.maxLength"]);
    });

    it("PATCH: parche parcial, null borra un campo, un required no se borra", async () => {
      const created = bodyOf(await user({ area: "ventas", edad: 20 }));
      const url = `${tp(a)}/users/${String(created.id)}`;
      const after = bodyOf(
        await admin.patch(url, { attributes: { edad: null, tier: "pro" } }).expect(200),
      );
      expect(after.attributes).toEqual({ area: "ventas", tier: "pro" });
      const bad = await admin.patch(url, { attributes: { area: null } });
      expect(bad.status).toBe(422);
      expect(bodyOf(bad).reasons).toEqual(["area.required"]);
      const unknown = await admin.patch(url, { attributes: { zzz: "x" } });
      expect(bodyOf(unknown).reasons).toEqual(["zzz.unknown"]);
    });

    it("filtra el listado por un atributo declarado y rechaza claves no declaradas o peligrosas", async () => {
      const a1 = bodyOf(await user({ area: "filtrado", edad: 51, tags: ["x", "y"] }));
      await user({ area: "otraarea", edad: 52 });
      const by = async (k: string, v: string) =>
        bodyOf(
          await admin.get(
            `${tp(a)}/users?attrKey=${encodeURIComponent(k)}&attrValue=${encodeURIComponent(v)}`,
          ),
        );
      const hit = (await by("area", "filtrado")).items as JsonObject[];
      expect(hit.map((u) => u.id)).toEqual([a1.id]);
      expect(((await by("edad", "51")).items as JsonObject[]).map((u) => u.id)).toEqual([a1.id]);
      expect(((await by("tags", "y")).items as JsonObject[]).map((u) => u.id)).toEqual([a1.id]);
      for (const [k, v, reason] of [
        ["nope", "x", "nope.unknown"],
        ["edad", "mucho", "edad.type"],
        ["constructor", "x", "constructor.unknown"],
        ["__proto__", "x", "attributes.key"],
        ["area') OR 1=1 --", "x", "attributes.key"],
      ] as const) {
        const r = await admin.get(
          `${tp(a)}/users?attrKey=${encodeURIComponent(k)}&attrValue=${encodeURIComponent(v)}`,
        );
        expect(r.status, k).toBe(422);
        expect(bodyOf(r).reasons).toEqual([reason]);
      }
    });

    it("una clave con caracteres peligrosos se rechaza sin repetirla", async () => {
      const r = await user({ area: "ok", "a'; DROP TABLE user;--": "x", "<img src=x>": "y" });
      expect(r.status).toBe(422);
      expect(bodyOf(r).reasons).toEqual(["attributes.key"]);
      expect(JSON.stringify(r.body)).not.toContain("DROP");
      expect(JSON.stringify(r.body)).not.toContain("<img");
    });

    it("emite user.created / user.updated con los atributos y no repite el cambio sin diferencias", async () => {
      t.prisma.webhookEvent.rows.length = 0;
      const created = bodyOf(await user({ area: "compras" }));
      const url = `${tp(a)}/users/${String(created.id)}`;
      await admin.patch(url, { attributes: { edad: 40 } }).expect(200);
      await admin.patch(url, { attributes: { edad: 40 } }).expect(200);
      const events = t.prisma.webhookEvent.rows.filter((e) => e.subject === created.id);
      expect(events.map((e) => e.type)).toEqual(["user.created", "user.updated"]);
      expect(events[1]?.payload).toMatchObject({
        changes: ["attributes"],
        attributes: { area: "compras", edad: 40, tier: "free" },
      });
    });
  });

  describe("otras entidades", () => {
    it("tenant, rol, cliente, recurso y membresía llevan sus atributos validados", async () => {
      await define({ entity: "tenant", key: "plan", type: "enum", options: ["a", "b"] });
      const patched = bodyOf(await admin.patch(tp(a), { attributes: { plan: "a" } }).expect(200));
      expect(patched.attributes).toEqual({ plan: "a" });
      expect((await admin.patch(tp(a), { attributes: { plan: "z" } })).status).toBe(422);
      expect(bodyOf(await admin.get(tp(a)).expect(200)).attributes).toEqual({ plan: "a" });

      await define({ entity: "client", key: "owner_team", maxLength: 30 });
      const client = bodyOf(
        await admin
          .post(`${tp(a)}/clients`, {
            name: "App",
            type: "public",
            grantTypes: ["authorization_code"],
            redirectUris: ["https://app.example.com/cb"],
            attributes: { owner_team: "plataforma" },
          })
          .expect(201),
      );
      expect(client.attributes).toEqual({ owner_team: "plataforma" });
      const c2 = bodyOf(
        await admin
          .patch(`${tp(a)}/clients/${String(client.id)}`, { attributes: { owner_team: null } })
          .expect(200),
      );
      expect(c2.attributes).toEqual({});
      expect(
        (await admin.patch(`${tp(a)}/clients/${String(client.id)}`, { attributes: { x: 1 } }))
          .status,
      ).toBe(422);

      await define({ entity: "resource", key: "criticality", type: "integer", min: 1, max: 5 });
      const resource = bodyOf(
        await admin
          .post(`${tp(a)}/resources`, {
            identifier: "https://api.example.com/orders",
            name: "Orders",
            attributes: { criticality: 3 },
          })
          .expect(201),
      );
      expect(resource.attributes).toEqual({ criticality: 3 });

      const role = bodyOf(
        await admin
          .post(`${tp(a)}/roles`, { name: "con-attrs", attributes: { campo_0: true } })
          .expect(201),
      );
      expect(role.attributes).toEqual({ campo_0: true });
      expect(
        (await admin.post(`${tp(a)}/roles`, { name: "mal", attributes: { campo_0: "si" } })).status,
      ).toBe(422);
    });

    it("membresía: alta, cambio y baja con el evento membership.changed", async () => {
      await define({ entity: "membership", key: "cost_center", maxLength: 10 });
      const guest = await makeUser(t, b.tenant.id, "invitado@beta.example.com");
      // el administrador de alfa pertenece también al tenant de origen de la persona invitada
      await t.prisma.tenantMembership.create({
        data: { tenantId: b.tenant.id, userId: a.admin.id },
      });
      t.prisma.webhookEvent.rows.length = 0;
      await admin
        .put(`${tp(a)}/memberships/${guest.publicId}`, {
          attributes: { cost_center: "CC1" },
        })
        .expect(204);
      const list = bodyOf(await admin.get(`${tp(a)}/memberships`).expect(200));
      const row = (list.items as JsonObject[]).find((m) => m.userId === guest.publicId);
      expect(row?.attributes).toEqual({ cost_center: "CC1" });
      const upd = bodyOf(
        await admin
          .patch(`${tp(a)}/memberships/${guest.publicId}`, {
            attributes: { cost_center: "CC2" },
          })
          .expect(200),
      );
      expect(upd.attributes).toEqual({ cost_center: "CC2" });
      expect(
        (
          await admin.patch(`${tp(a)}/memberships/${guest.publicId}`, {
            attributes: { otro: 1 },
          })
        ).status,
      ).toBe(422);
      await admin.delete(`${tp(a)}/memberships/${guest.publicId}`).expect(204);
      const changes = t.prisma.webhookEvent.rows
        .filter((e) => e.type === "membership.changed")
        .map((e) => (e.payload as JsonObject).change);
      expect(changes).toEqual(["added", "updated", "removed"]);
    });
  });

  describe("autoservicio /v1/me", () => {
    let me: ReturnType<typeof api>;
    let who: { publicId: string };

    beforeAll(async () => {
      const u = await makeUser(t, a.tenant.id, "yo@alfa.example.com", {
        displayName: "Yo",
        attributes: { area: "ventas", nick: "yo", doc: "doc-oculto-zq" },
      });
      who = { publicId: u.publicId };
      me = api(t, await tokenFor(t, u, a.tenant, { audience: t.config.selfApi.audience }));
    });

    it("solo muestra y edita los campos editableBy self", async () => {
      const profile = bodyOf(await me.get("/v1/me").expect(200));
      const attrs = profile.attributes as { fields: JsonObject[]; values: JsonObject };
      expect(attrs.fields.map((f) => f.key)).toEqual(["nick"]);
      expect(attrs.values).toEqual({ nick: "yo" });
      expect(JSON.stringify(profile)).not.toContain("doc-oculto-zq");
      const done = bodyOf(
        await me.patch("/v1/me/attributes", { attributes: { nick: "nuevo" } }).expect(200),
      );
      expect((done as { values: JsonObject }).values).toEqual({ nick: "nuevo" });
      const row = t.prisma.user.rows.find((x) => x.publicId === who.publicId);
      expect(row?.attributes).toEqual({ area: "ventas", nick: "nuevo", doc: "doc-oculto-zq" });
    });

    it("no puede tocar lo que es del administrador ni claves no declaradas", async () => {
      const ro = await me.patch("/v1/me/attributes", { attributes: { area: "hack" } });
      expect(ro.status).toBe(422);
      expect(bodyOf(ro).reasons).toEqual(["area.readonly"]);
      const un = await me.patch("/v1/me/attributes", { attributes: { zzz: 1 } });
      expect(bodyOf(un).reasons).toEqual(["zzz.unknown"]);
      const big = await me.patch("/v1/me/attributes", { attributes: { nick: "x".repeat(13) } });
      expect(bodyOf(big).reasons).toEqual(["nick.maxLength"]);
      await me.patch("/v1/me/attributes", { attributes: "x" }).expect(400);
    });
  });

  describe("alta pública", () => {
    it("pide los campos self obligatorios y los valida antes de responder", async () => {
      const c = await t.prisma.tenant.create({
        data: { slug: "abierto", name: "Abierto", settings: { registration: { enabled: true } } },
      });
      await t.prisma.identitySource.create({
        data: { tenantId: c.id, kind: "internal", name: "internal", priority: 10 },
      });
      await t.prisma.attributeDefinition.create({
        data: {
          tenantId: c.id,
          entity: "user",
          key: "pais",
          label,
          type: "enum",
          options: ["py", "ar"],
          required: true,
          editableBy: "self",
        },
      });
      await t.prisma.attributeDefinition.create({
        data: {
          tenantId: c.id,
          entity: "user",
          key: "extra",
          label,
          type: "string",
          options: [],
          editableBy: "self",
        },
      });
      const post = (body: Record<string, unknown>): request.Test =>
        request(t.app.getHttpServer())
          .post("/v1/tenants/abierto/register")
          .set("Origin", LOGIN_UI_ORIGIN)
          .send(body);
      const fields = bodyOf(
        await request(t.app.getHttpServer()).get("/v1/tenants/abierto/register-fields").expect(200),
      );
      expect((fields.fields as JsonObject[]).map((f) => f.key)).toEqual(["pais"]);
      const pw = "una frase larga y segura 2026";
      const missing = await post({ email: "n1@example.com", password: pw });
      expect(missing.status).toBe(422);
      expect(bodyOf(missing).reasons).toEqual(["pais.required"]);
      const bad = await post({ email: "n1@example.com", password: pw, attributes: { pais: "xx" } });
      expect(bodyOf(bad).reasons).toEqual(["pais.option"]);
      await post({ email: "n1@example.com", password: pw, attributes: { pais: "py" } }).expect(202);
      const user = t.prisma.user.rows.find((u) => u.email === "n1@example.com");
      expect(user?.attributes).toEqual({ pais: "py" });
      // registro apagado: 404, igual que el alta
      await request(t.app.getHttpServer()).get("/v1/tenants/alfa/register-fields").expect(404);
    });
  });

  describe("claims en el access token", () => {
    const decode = (jwt: string): JsonObject =>
      JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8")) as JsonObject;

    async function tokenWith(scope: string, userId: string): Promise<JsonObject> {
      const client = await t.prisma.client.create({
        data: {
          tenantId: a.tenant.id,
          clientId: `c_${scope.replace(/\W/g, "")}_${userId.slice(0, 6)}`,
          name: "x",
          type: "public",
        },
      });
      const issued = await t.app.get(TokenIssuerService).issueAccessToken({
        client: client as never,
        tenant: a.tenant as never,
        subject: userId,
        audience: ["https://api.example.com"],
        scope,
      });
      return decode(issued.token);
    }

    it("salen solo bajo `ext`, con el scope pedido y el nombre en la allowlist", async () => {
      await define({ key: "departamento", claim: { name: "dept", scope: "profile" } });
      await define({ key: "nivel", type: "integer", claim: { name: "level", scope: "org" } });
      const u = await makeUser(t, a.tenant.id, "claims@alfa.example.com", {
        attributes: { departamento: "ventas", nivel: 3 },
      });
      const profile = await tokenWith("openid profile", u.publicId);
      expect(profile.ext).toEqual({ dept: "ventas" });
      const both = await tokenWith("openid profile org", u.publicId);
      expect(both.ext).toEqual({ dept: "ventas", level: 3 });
      const none = await tokenWith("openid", u.publicId);
      expect(none).not.toHaveProperty("ext");
      expect(both.sub).toBe(u.publicId);
      expect(both).not.toHaveProperty("dept");
    });

    it("una definición con un claim reservado guardada a mano no pisa sub, roles ni permissions", async () => {
      // Aun si alguien escribe la definición saltando la API, el emisor revalida: nada reservado sale.
      for (const name of ["sub", "roles", "permissions", "iss", "aud", "tenant", "amr", "acr"]) {
        await t.prisma.attributeDefinition.create({
          data: {
            tenantId: a.tenant.id,
            entity: "user",
            key: `x_${name}`,
            label,
            type: "string",
            options: [],
            claim: { name, scope: "profile" },
          },
        });
      }
      const u = await makeUser(t, a.tenant.id, "evil@alfa.example.com", {
        attributes: Object.fromEntries(
          ["sub", "roles", "permissions", "iss", "aud", "tenant", "amr", "acr"].map((n) => [
            `x_${n}`,
            "forjado",
          ]),
        ),
      });
      const claims = await tokenWith("openid profile", u.publicId);
      expect(claims.sub).toBe(u.publicId);
      expect(claims.iss).not.toBe("forjado");
      expect(claims.aud).not.toBe("forjado");
      for (const n of ["roles", "permissions", "tenant", "amr", "acr"]) {
        expect(claims[n]).not.toBe("forjado");
      }
      const ext = (claims.ext ?? {}) as JsonObject;
      // `roles` no es reservado y está en la allowlist de esta prueba, pero sigue encerrado en `ext`.
      expect(
        Object.keys(ext).filter((k) => ["sub", "permissions", "iss", "aud"].includes(k)),
      ).toEqual([]);
      expect(claims.roles).toBeUndefined();
    });
  });

  describe("reglas map: set_attribute", () => {
    it("escribe atributos del usuario validados contra la definición y descarta lo inválido", async () => {
      await define({ key: "sede", maxLength: 20 });
      const source = await t.prisma.identitySource.create({
        data: { tenantId: a.tenant.id, kind: "ldap", name: "ldap1", priority: 20, config: {} },
      });
      const mk = (attribute: string, target: string, value: string) =>
        t.prisma.identitySourceMapRule.create({
          data: {
            tenantId: a.tenant.id,
            identitySourceId: source.id,
            attribute,
            operator: "equals",
            pattern: "si",
            action: "set_attribute",
            target,
            claimValue: value,
          },
        });
      await mk("grp", "sede", "asuncion");
      await mk("grp", "no_declarado", "x");
      await mk("grp", "edad", "doce");
      const u = await makeUser(t, a.tenant.id, "ldap@alfa.example.com", {
        identitySourceId: source.id,
        attributes: { area: "ventas" },
      });
      const result = await t.app
        .get(IdentityMappingService)
        .sync(source as never, u as never, { grp: "si" });
      expect(result.changed).toBe(true);
      const row = t.prisma.user.rows.find((x) => x.id === u.id);
      expect(row?.attributes).toEqual({ area: "ventas", sede: "asuncion" });
    });

    it("la API de reglas exige que el atributo exista y que el valor sirva", async () => {
      const source = await t.prisma.identitySource.create({
        data: { tenantId: a.tenant.id, kind: "ldap", name: "ldap2", priority: 21, config: {} },
      });
      const url = `${tp(a)}/identity-sources/${String(source.publicId)}/map-rules`;
      const rule = (over: Record<string, unknown>): Record<string, unknown> => ({
        attribute: "dept",
        operator: "equals",
        pattern: "x",
        action: "set_attribute",
        target: "sede",
        claimValue: "asuncion",
        ...over,
      });
      await admin.post(url, rule({})).expect(201);
      expect(bodyOf(await admin.post(url, rule({ target: "nope" }))).reasons).toContain(
        "target.attributeUndefined",
      );
      expect(bodyOf(await admin.post(url, rule({ target: "constructor" }))).reasons).toContain(
        "target.attribute",
      );
      expect(bodyOf(await admin.post(url, rule({ claimValue: "x".repeat(30) }))).reasons).toContain(
        "claimValue",
      );
    });
  });
});
