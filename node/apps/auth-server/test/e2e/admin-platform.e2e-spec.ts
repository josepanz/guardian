// Consola de administración (e2e, sin base): master keys y proveedores de notificación (solo lectura,
// sin material secreto, solo para el operador de la plataforma), ledger de envíos, auditoría con
// verificación de la cadena (y detección de manipulación), y los ajustes nuevos de tenant (passkey)
// y de fuente federada (política MFA).
import {
  api,
  makeRole,
  makeUser,
  assign,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";

const list = (res: { body: unknown }): JsonObject[] => bodyOf(res).items as JsonObject[];

describe("consola: plataforma, auditoría y ajustes (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  const base = (): string => `/v1/admin/tenants/${a.tenant.publicId}`;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    // El operador de la plataforma tiene además los permisos globales.
    const ops = await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS);
    const op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(t, a.tenant.id, op.id, ops.id);
    operator = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  describe("master keys y proveedores (solo lectura, sin secretos)", () => {
    it("el operador ve versión, estado y KCV; nunca material de clave", async () => {
      const res = await operator.get("/v1/admin/master-keys").expect(200);
      expect(list(res)).toEqual([
        expect.objectContaining({
          version: 1,
          state: "active",
          kcv: expect.stringMatching(/^[0-9a-f]{6}$/) as unknown,
        }),
      ]);
      expect(JSON.stringify(res.body)).not.toContain("11".repeat(32));
      expect(Object.keys(list(res)[0] ?? {}).sort()).toEqual(
        ["activatedAt", "kcv", "provider", "retiredAt", "state", "version"].sort(),
      );
    });

    it("un admin de tenant NO ve los recursos globales (403), tampoco los de otro tenant", async () => {
      await admin.get("/v1/admin/master-keys").expect(403);
      await admin.get("/v1/admin/notification-providers").expect(403);
    });

    it("proveedores de notificación: cadena por canal y estado del circuito, sin credenciales", async () => {
      const res = await operator.get("/v1/admin/notification-providers").expect(200);
      const channels = bodyOf(res).channels as { channel: string; providers: JsonObject[] }[];
      expect(channels.map((c) => c.channel)).toEqual(["sms", "email"]);
      expect(channels.flatMap((c) => c.providers)).toEqual(
        expect.arrayContaining([{ name: "console", state: "closed" }]),
      );
      expect(JSON.stringify(res.body)).not.toMatch(/secret|password|token|apiKey/i);
    });

    it("ledger de envíos del tenant: destinatario enmascarado y solo el propio", async () => {
      await t.prisma.notificationLog.create({
        data: {
          tenantId: a.tenant.id,
          channel: "email",
          provider: "console",
          recipientMasked: "a***@example.com",
          template: "otp",
          status: "sent",
          attempt: 1,
        },
      });
      await t.prisma.notificationLog.create({
        data: {
          tenantId: b.tenant.id,
          channel: "email",
          provider: "console",
          recipientMasked: "b***@example.com",
          template: "otp",
          status: "sent",
          attempt: 1,
        },
      });
      const res = await admin.get(`${base()}/notifications`).expect(200);
      expect(list(res).map((r) => r.recipient)).toEqual(["a***@example.com"]);
    });
  });

  describe("auditoría", () => {
    it("lista los eventos del tenant, del más nuevo al más viejo, con filtros y paginación", async () => {
      for (let i = 0; i < 3; i++) {
        await admin.post(`${base()}/roles`, { name: `rol-${String(i)}` }).expect(201);
      }
      const all = list(await admin.get(`${base()}/audit`).expect(200));
      expect(all.length).toBeGreaterThanOrEqual(3);
      const seqs = all.map((e) => Number(e.seq));
      expect([...seqs].sort((x, y) => y - x)).toEqual(seqs);
      expect(all[0]).toMatchObject({
        outcome: "success",
        hash: expect.stringMatching(/^[0-9a-f]{64}$/) as unknown,
      });

      const first = bodyOf(await admin.get(`${base()}/audit?limit=2`).expect(200));
      expect(first.items as unknown[]).toHaveLength(2);
      expect(typeof first.nextBefore).toBe("number");
      const next = bodyOf(
        await admin.get(`${base()}/audit?limit=2&before=${String(first.nextBefore)}`).expect(200),
      );
      expect(
        (next.items as JsonObject[]).every((e) => Number(e.seq) < Number(first.nextBefore)),
      ).toBe(true);

      const filtered = list(await admin.get(`${base()}/audit?action=admin.roles`).expect(200));
      expect(filtered.length).toBeGreaterThanOrEqual(3);
      expect(filtered.every((e) => String(e.action).startsWith("admin.roles"))).toBe(true);
      await admin.get(`${base()}/audit?outcome=raro`).expect(400);
      await admin.get(`${base()}/audit?limit=1000`).expect(400);
    });

    it("no muestra eventos de otro tenant y un admin ajeno recibe 404", async () => {
      const beta = api(t, await tokenFor(t, b.admin, b.tenant));
      await beta.post(`/v1/admin/tenants/${b.tenant.publicId}/roles`, {
        name: "solo-beta",
      });
      const mine = list(await admin.get(`${base()}/audit`).expect(200));
      expect(mine.some((e) => String(e.resource).includes("solo-beta"))).toBe(false);
      await beta.get(`${base()}/audit`).expect(404);
      await beta.post(`${base()}/audit/verify`).expect(404);
    });

    it("verifica la cadena (ok con su longitud) y detecta una fila manipulada", async () => {
      const ok = bodyOf(await admin.post(`${base()}/audit/verify`).expect(200));
      expect(ok).toMatchObject({
        ok: true,
        head: expect.stringMatching(/^[0-9a-f]{64}$/) as unknown,
      });
      expect(Number(ok.length)).toBeGreaterThan(3);
      // La verificación misma queda auditada.
      expect(
        list(await admin.get(`${base()}/audit?action=admin.audit.verify`).expect(200)).length,
      ).toBeGreaterThanOrEqual(1);

      const scope = `tenant:${a.tenant.publicId}`;
      const victim = t.prisma.auditEvent.rows.find((r) => r.scope === scope && r.seq === 2);
      expect(victim).toBeDefined();
      const original = victim?.actor;
      if (victim !== undefined) victim.actor = "user:otro";
      const bad = bodyOf(await admin.post(`${base()}/audit/verify`).expect(200));
      expect(bad.ok).toBe(false);
      expect(typeof bad.code).toBe("string");
      if (victim !== undefined) victim.actor = original ?? "";
    });

    it("sin audit:verify no se puede verificar (403); con solo audit:read se lista", async () => {
      const reader = await makeRole(t, a.tenant.id, "lector", ["audit:read"]);
      const user = await makeUser(t, a.tenant.id, "lector@alfa.example.com");
      await assign(t, a.tenant.id, user.id, reader.id);
      const me = api(t, await tokenFor(t, user, a.tenant));
      await me.get(`${base()}/audit`).expect(200);
      await me.post(`${base()}/audit/verify`).expect(403);
    });
  });

  describe("ajustes de tenant y de fuente", () => {
    it("passkeyLogin se activa por PATCH (con step-up), se refleja en la vista y conserva la política MFA", async () => {
      await admin.patch(base(), { mfa: { mode: "required" } }).expect(200);
      const res = bodyOf(await admin.patch(base(), { passkeyLogin: true }).expect(200));
      expect(res).toMatchObject({ passkeyLogin: true, mfa: { mode: "required" } });
      const got = bodyOf(await admin.get(base()).expect(200));
      expect(got).toMatchObject({ passkeyLogin: true, mfa: { mode: "required" } });
      const off = bodyOf(await admin.patch(base(), { passkeyLogin: false }).expect(200));
      expect(off.passkeyLogin).toBe(false);
      await admin.patch(base(), { passkeyLogin: "si" }).expect(400);
    });

    it("registrationEnabled enciende y apaga el autoregistro sin pisar el resto de settings", async () => {
      await admin.patch(base(), { passkeyLogin: true }).expect(200);
      expect(bodyOf(await admin.get(base()).expect(200)).registrationEnabled).toBe(false);
      const on = bodyOf(await admin.patch(base(), { registrationEnabled: true }).expect(200));
      expect(on).toMatchObject({ registrationEnabled: true, passkeyLogin: true });
      const row = t.prisma.tenant.rows.find((x) => x.publicId === a.tenant.publicId);
      expect(row?.settings).toMatchObject({ registration: { enabled: true } });
      const off = bodyOf(await admin.patch(base(), { registrationEnabled: false }).expect(200));
      expect(off).toMatchObject({ registrationEnabled: false, passkeyLogin: true });
      await admin.patch(base(), { registrationEnabled: "si" }).expect(400);
    });

    it("cambiar la política de un tenant exige MFA reciente (401 con un token sin acr)", async () => {
      const weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: "urn:guardian:acr:1" }));
      await weak.patch(base(), { passkeyLogin: true }).expect(401);
    });

    it("fuente federada: federatedMfaPolicy se crea, se cambia y solo admite los dos valores", async () => {
      const created = bodyOf(
        await admin
          .post(`${base()}/identity-sources`, {
            kind: "internal",
            name: "con-politica",
            federatedMfaPolicy: "trust_idp_amr",
          })
          .expect(201),
      );
      expect(created.federatedMfaPolicy).toBe("trust_idp_amr");
      const plain = bodyOf(
        await admin
          .post(`${base()}/identity-sources`, { kind: "internal", name: "sin-politica" })
          .expect(201),
      );
      expect(plain.federatedMfaPolicy).toBe("require_local_mfa");
      const patched = bodyOf(
        await admin
          .patch(`${base()}/identity-sources/${String(created.id)}`, {
            federatedMfaPolicy: "require_local_mfa",
          })
          .expect(200),
      );
      expect(patched.federatedMfaPolicy).toBe("require_local_mfa");
      await admin
        .patch(`${base()}/identity-sources/${String(created.id)}`, {
          federatedMfaPolicy: "confiar",
        })
        .expect(400);
    });
  });
});
