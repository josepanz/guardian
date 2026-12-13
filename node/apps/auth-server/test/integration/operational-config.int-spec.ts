// Integración con PostgreSQL (y Redis) REALES de la configuración operativa de la oleada 14b:
// política de login (trigger de auditoría, caché compartida entre réplicas), proveedores de
// notificación (secretos fuera del log de auditoría de datos), branding y eventos de seguridad.
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { LoginPolicyService } from "../../src/modules/login-policy/login-policy.service";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

interface LogRow {
  table_name: string;
  operation: string;
  changed_columns: string[];
  old_data: Record<string, unknown> | null;
  new_data: Record<string, unknown> | null;
  actor: string;
  reason: string | null;
  record_public_id: string | null;
}

describe.skipIf(!REAL_DB)("configuración operativa (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  let operatorId: string;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "opcfg");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    const ops = await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS);
    const op = await makeUser(t, a.tenant.id, "operador@opcfg.example.com");
    await assign(t, a.tenant.id, op.id, ops.id);
    operatorId = op.publicId;
    operator = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  describe("política de login", () => {
    it("el PUT de tenant deja actor, motivo y diff de settings en data_audit_log", async () => {
      await admin
        .put(`/v1/admin/tenants/${a.tenant.publicId}/login-policy`, { maxFailedAttempts: 9 })
        .set("X-Change-Reason", "endurecer")
        .expect(200);
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'tenant' AND record_public_id = ${a.tenant.publicId}
        ORDER BY seq DESC LIMIT 1`;
      expect(rows[0]).toMatchObject({
        operation: "U",
        actor: `user:${a.admin.publicId}`,
        reason: "endurecer",
      });
      expect(rows[0]?.changed_columns).toContain("settings");
      expect(JSON.stringify(rows[0]?.new_data)).toContain("maxFailedAttempts");
    });

    it("el PUT de plataforma crea platform_setting auditado y rige sobre el entorno", async () => {
      await operator
        .put("/v1/admin/platform/login-policy", { ipMaxFailedAttempts: 11 })
        .set("X-Change-Reason", "ajuste")
        .expect(200);
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'platform_setting' ORDER BY seq`;
      expect(rows.map((r) => r.operation)).toEqual(["I"]);
      expect(rows[0]).toMatchObject({ actor: `user:${operatorId}`, reason: "ajuste" });
      const { ipMaxFailedAttempts } = await t.app.get(LoginPolicyService).effectiveIp();
      expect(ipMaxFailedAttempts).toBe(11);
      await operator
        .put("/v1/admin/platform/login-policy", { ipMaxFailedAttempts: 12 })
        .expect(200);
      const after = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'platform_setting' ORDER BY seq`;
      expect(after.map((r) => r.operation)).toEqual(["I", "U"]);
    });

    it("la caché (Redis si hay) se invalida: la lectura posterior ve el valor nuevo", async () => {
      const path = `/v1/admin/tenants/${a.tenant.publicId}/login-policy`;
      const policy = t.app.get(LoginPolicyService);
      await admin.put(path, { maxFailedAttempts: 6 }).expect(200);
      expect((await policy.effectiveForTenant(a.tenant.id)).maxFailedAttempts).toBe(6);
      await admin.put(path, { maxFailedAttempts: 14 }).expect(200);
      expect((await policy.effectiveForTenant(a.tenant.id)).maxFailedAttempts).toBe(14);
      expect(bodyOf(await admin.get(path).expect(200)).configured).toEqual({
        maxFailedAttempts: 14,
      });
    });

    it.skipIf(process.env.TEST_REDIS_URL === undefined)(
      "con Redis la caché es compartida: un PUT en la réplica B se ve de inmediato en la A",
      async () => {
        const b = await createTestApp({ THROTTLE_LIMIT: "100000" }, [], { reset: false });
        try {
          const id = a.tenant.id;
          const onA = t.app.get(LoginPolicyService);
          await admin
            .put(`/v1/admin/tenants/${a.tenant.publicId}/login-policy`, { maxFailedAttempts: 20 })
            .expect(200);
          expect((await onA.effectiveForTenant(id)).maxFailedAttempts).toBe(20); // A cachea
          const viaB = api(b, await tokenFor(b, a.admin, a.tenant));
          await viaB
            .put(`/v1/admin/tenants/${a.tenant.publicId}/login-policy`, { maxFailedAttempts: 25 })
            .expect(200);
          expect((await onA.effectiveForTenant(id)).maxFailedAttempts).toBe(25);
        } finally {
          await b.app.close();
        }
      },
    );
  });
});
