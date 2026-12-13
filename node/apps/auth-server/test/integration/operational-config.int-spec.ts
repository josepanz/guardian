// Integración con PostgreSQL (y Redis) REALES de la configuración operativa de la oleada 14b:
// política de login (trigger de auditoría, caché compartida entre réplicas), proveedores de
// notificación (secretos fuera del log de auditoría de datos), branding y eventos de seguridad.
import { NotificationService } from "../../src/modules/notifications/notification.service";
import { auditChainHash } from "@josepanz/guardian-core";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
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

const twilioCreate = vi.fn<(arg: unknown) => Promise<unknown>>();
vi.mock("twilio", () => ({
  __esModule: true,
  default: vi.fn(() => ({ messages: { create: twilioCreate } })),
}));

const dump = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (typeof x === "bigint" ? String(x) : x));

const SECRET = "tok-ultra-secreto-int-5a6b7c";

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
  describe("proveedores de notificación", () => {
    const PATH = "/v1/admin/notification-providers";
    let providerId = "";

    it("el alta guarda el bloque GKB-1 y el log de auditoría de datos NO contiene el secreto ni el bloque", async () => {
      const res = await operator
        .post(PATH, {
          channel: "sms",
          type: "twilio",
          name: "sms-real",
          priority: 1,
          settings: { accountSid: "AC1234567890", from: "+15550100" },
          secret: { authToken: SECRET },
        })
        .set("X-Change-Reason", "alta de prueba")
        .expect(201);
      providerId = String(bodyOf(res).id);
      expect(JSON.stringify(res.body)).not.toContain(SECRET);
      const stored = await prisma.$queryRaw<{ secret_block: string }[]>`
        SELECT secret_block FROM notification_provider WHERE public_id = ${providerId}`;
      expect(stored[0]?.secret_block).toMatch(/^gkb1\./);
      expect(stored[0]?.secret_block).not.toContain(SECRET);
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'notification_provider' ORDER BY seq`;
      expect(rows.map((r) => r.operation)).toEqual(["I"]);
      expect(rows[0]).toMatchObject({ actor: `user:${operatorId}`, reason: "alta de prueba" });
      expect(Object.keys(rows[0]?.new_data ?? {})).not.toContain("secret_block");
      expect(dump(rows)).not.toContain(SECRET);
      expect(dump(rows)).not.toContain("gkb1.");
    });

    it("un cambio de secreto aparece como columna cambiada pero sin valores, ni antes ni después", async () => {
      await operator
        .patch(`${PATH}/${providerId}`, { secret: { authToken: "nuevo-token-int-9z8y7x" } })
        .expect(200);
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'notification_provider' ORDER BY seq`;
      expect(rows.map((r) => r.operation)).toEqual(["I", "U"]);
      expect(rows[1]?.changed_columns).toContain("secret_block");
      const text = dump(rows);
      expect(text).not.toContain("nuevo-token");
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain("gkb1.");
      expect(rows[1]?.old_data).not.toHaveProperty("secret_block");
    });

    it("la cadena sale de la base (secreto abierto en el servidor) y respeta el estado", async () => {
      twilioCreate.mockReset().mockResolvedValue({});
      const svc = t.app.get(NotificationService);
      const send = (): Promise<boolean> =>
        svc.deliver({
          channel: "sms",
          to: "+15550199",
          template: "otp",
          tenantSlug: "opcfg",
          vars: { code: "123456", minutes: "5" },
        });
      expect(await send()).toBe(true);
      expect(twilioCreate).toHaveBeenCalledOnce();
      await operator.patch(`${PATH}/${providerId}/status`, { status: "disabled" }).expect(200);
      twilioCreate.mockClear();
      expect(await send()).toBe(true); // vuelve la cadena de entorno (console, fuera de producción)
      expect(twilioCreate).not.toHaveBeenCalled();
      await operator.patch(`${PATH}/${providerId}/status`, { status: "active" }).expect(200);
      expect(await send()).toBe(true);
      expect(twilioCreate).toHaveBeenCalledOnce();
    });

    it("el borrado lógico queda auditado (D lógico = U) y descarta el secreto de la fila", async () => {
      await operator.delete(`${PATH}/${providerId}`).set("X-Change-Reason", "baja").expect(204);
      const stored = await prisma.$queryRaw<{ secret_block: string | null; status: string }[]>`
        SELECT secret_block, status::text AS status FROM notification_provider WHERE public_id = ${providerId}`;
      expect(stored[0]).toEqual({ secret_block: null, status: "deleted" });
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'notification_provider' ORDER BY seq DESC LIMIT 1`;
      expect(rows[0]).toMatchObject({ operation: "U", reason: "baja" });
    });
  });
  describe("branding", () => {
    const LIGHT = {
      primary: "#1d4ed8",
      accent: "#0f766e",
      bg: "#ffffff",
      surface: "#f3f4f6",
      text: "#111827",
      muted: "#4b5563",
      danger: "#b91c1c",
    };

    it("el PUT del tenant se lee en la ruta pública y queda auditado; el de plataforma crea platform_setting", async () => {
      await admin
        .put(`/v1/admin/tenants/${a.tenant.publicId}/branding`, {
          palette: { light: LIGHT },
          radius: 6,
          screens: { login: { radius: 0 } },
        })
        .set("X-Change-Reason", "marca")
        .expect(200);
      const pub = await admin.get(`/v1/admin/tenants/${a.tenant.publicId}/branding`).expect(200);
      expect(bodyOf(pub)).toMatchObject({ radius: 6 });
      const rows = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'tenant' AND record_public_id = ${a.tenant.publicId}
        ORDER BY seq DESC LIMIT 1`;
      expect(rows[0]).toMatchObject({ actor: `user:${a.admin.publicId}`, reason: "marca" });
      await operator.put("/v1/admin/platform/branding", { palette: { light: LIGHT } }).expect(200);
      const platform = await prisma.$queryRaw<{ value: unknown }[]>`
        SELECT value FROM platform_setting WHERE key = 'branding'`;
      expect(JSON.stringify(platform[0]?.value)).toContain("#1d4ed8");
    });

    it("la validación corre igual contra la base real: contraste y overrides inválidos dan 422 y no guardan", async () => {
      await admin
        .put(`/v1/admin/tenants/${a.tenant.publicId}/branding`, {
          palette: { light: { ...LIGHT, text: "#cccccc" } },
        })
        .expect(422);
      const pub = await admin.get(`/v1/admin/tenants/${a.tenant.publicId}/branding`).expect(200);
      expect(bodyOf(pub)).toMatchObject({ radius: 6 });
    });
  });
  describe("borrado lógico pendiente de la 14a", () => {
    it("consumers: el nombre borrado se reutiliza y restaurar sobre uno vivo da 409 (único parcial)", async () => {
      const path = `/v1/admin/tenants/${a.tenant.publicId}/consumers`;
      const first = bodyOf(await admin.post(path, { name: "facturacion" }).expect(201));
      await admin
        .delete(`${path}/${String(first.id)}`)
        .set("X-Change-Reason", "baja")
        .expect(204);
      const second = bodyOf(await admin.post(path, { name: "facturacion" }).expect(201));
      await admin.post(`${path}/${String(first.id)}/restore`).expect(409);
      await admin.delete(`${path}/${String(second.id)}`).expect(204);
      const restored = bodyOf(await admin.post(`${path}/${String(first.id)}/restore`).expect(200));
      expect(restored).toMatchObject({ status: "suspended", deletedAt: null });
    });

    it("sources y sitios de captcha: deleted_at queda en la base y el trigger registra el cambio con actor y motivo", async () => {
      const root = `/v1/admin/tenants/${a.tenant.publicId}`;
      const source = bodyOf(
        await admin
          .post(`${root}/sources`, { name: "catalogo", audience: "https://api.example.com/c" })
          .expect(201),
      );
      await admin
        .delete(`${root}/sources/${String(source.id)}`)
        .set("X-Change-Reason", "retiro")
        .expect(204);
      const site = bodyOf(
        await admin
          .post(`${root}/captcha-sites`, { name: "contacto", allowedHosts: ["www.example.com"] })
          .expect(201),
      );
      await admin.delete(`${root}/captcha-sites/${String(site.id)}`).expect(204);
      const rows = await prisma.$queryRaw<{ n: bigint }[]>`
        SELECT count(*)::bigint AS n FROM source WHERE public_id = ${String(source.id)} AND deleted_at IS NOT NULL AND status = 'revoked'`;
      expect(Number(rows[0]?.n)).toBe(1);
      const log = await prisma.$queryRaw<LogRow[]>`
        SELECT * FROM data_audit_log WHERE table_name = 'source' AND record_public_id = ${String(source.id)} ORDER BY seq DESC LIMIT 1`;
      expect(log[0]).toMatchObject({ actor: `user:${a.admin.publicId}`, reason: "retiro" });
      expect(log[0]?.changed_columns).toEqual(expect.arrayContaining(["deleted_at", "status"]));
      await admin.post(`${root}/sources/${String(source.id)}/restore`).expect(200);
      await admin.post(`${root}/captcha-sites/${String(site.id)}/restore`).expect(200);
    });

    it("tenants: un miembro desde otro tenant lo borra, lo ve con includeDeleted y lo restaura", async () => {
      const other = await seedAdminTenant(t, "otro-tenant");
      const op = await makeUser(t, a.tenant.id, "super@opcfg.example.com");
      await assign(t, a.tenant.id, op.id, a.adminRole.id);
      await t.prisma.tenantMembership.create({
        data: { tenantId: other.tenant.id, userId: op.id },
      });
      await assign(t, other.tenant.id, op.id, other.adminRole.id);
      const sup = api(t, await tokenFor(t, op, a.tenant));
      await sup.delete(`/v1/admin/tenants/${other.tenant.publicId}`).expect(204);
      const all = bodyOf(await sup.get("/v1/admin/tenants?includeDeleted=true").expect(200));
      expect(
        (all.items as { slug: string; status: string }[]).find((x) => x.slug === "otro-tenant")
          ?.status,
      ).toBe("deleted");
      const restored = bodyOf(
        await sup.post(`/v1/admin/tenants/${other.tenant.publicId}/restore`).expect(200),
      );
      expect(restored).toMatchObject({ status: "active", deletedAt: null });
      await sup.post(`/v1/admin/tenants/${other.tenant.publicId}/restore`).expect(409);
    });
  });
  describe("eventos de seguridad", () => {
    const audit = (): string => `/v1/admin/tenants/${a.tenant.publicId}/audit`;

    it("un cambio de configuración deja el evento v2 y el diff de datos con el MISMO trace id (vista unificada)", async () => {
      await admin
        .put(`/v1/admin/tenants/${a.tenant.publicId}/login-policy`, { lockoutSeconds: 45 })
        .set("X-Change-Reason", "unificada")
        .expect(200);
      const events = await prisma.$queryRaw<
        { trace_id: string; code: string; canon_version: number; detail: unknown }[]
      >`SELECT trace_id, code, canon_version, detail FROM audit_event
        WHERE action = 'admin.login-policy.update' ORDER BY seq DESC LIMIT 1`;
      expect(events[0]).toMatchObject({
        code: "LOGIN_POLICY_CHANGED",
        canon_version: 2,
        detail: {},
      });
      const trace = String(events[0]?.trace_id);
      expect(trace).toMatch(/^[0-9a-f]{32}$/);
      const data = await prisma.$queryRaw<{ n: bigint }[]>`
        SELECT count(*)::bigint AS n FROM data_audit_log WHERE trace_id = ${trace} AND table_name = 'tenant'`;
      expect(Number(data[0]?.n)).toBeGreaterThanOrEqual(1);
      const res = bodyOf(
        await admin.get(`${audit()}?traceId=${trace}&includeData=true&lang=en`).expect(200),
      );
      const item = (res.items as Record<string, unknown>[])[0];
      expect(item).toMatchObject({
        code: "LOGIN_POLICY_CHANGED",
        name: "Login policy changed",
        canonVersion: 2,
        traceId: trace,
      });
      const changes = item?.dataChanges as { table: string; changedColumns: string[] }[];
      expect(changes.find((c) => c.table === "tenant")?.changedColumns).toContain("settings");
      // el filtro por código usa el índice (scope, code, seq) y solo ve eventos v2
      const byCode = bodyOf(await admin.get(`${audit()}?code=LOGIN_POLICY_CHANGED`).expect(200));
      expect((byCode.items as unknown[]).length).toBeGreaterThanOrEqual(1);
    });

    it("la cadena real con un evento v1 en el medio verifica; manipular el detalle de un v2 la rompe", async () => {
      const scope = `tenant:${a.tenant.publicId}`;
      const ring = t.app.get(KeyRingService).ring;
      const last = await prisma.auditEvent.findFirst({
        where: { scope },
        orderBy: { seq: "desc" },
      });
      if (last === null) throw new Error("sin eventos");
      const at = Math.floor(Date.now() / 1000);
      const legacy = {
        seq: last.seq + 1,
        at,
        prevHex: last.hash,
        actor: "legacy",
        action: "login",
        resource: "client:web",
        outcome: "success" as const,
        reason: "",
      };
      await prisma.auditEvent.create({
        data: {
          scope,
          seq: legacy.seq,
          at: new Date(at * 1000),
          actor: legacy.actor,
          action: legacy.action,
          resource: legacy.resource,
          outcome: "success",
          reason: "",
          prevHash: last.hash,
          hash: auditChainHash(ring, last.masterKeyVersion, scope, legacy),
          masterKeyVersion: last.masterKeyVersion,
        },
      });
      // un v2 después del v1: la cadena queda mezclada ac2 / ac1 / ac2
      await admin.put(`/v1/admin/tenants/${a.tenant.publicId}/branding`, { radius: 2 }).expect(200);
      const verify = bodyOf(await admin.post(`${audit()}/verify`, {}).expect(200));
      expect(verify.ok).toBe(true);
      const target = await prisma.auditEvent.findFirst({
        where: { scope, action: "admin.login-policy.update" },
        orderBy: { seq: "desc" },
      });
      if (target === null) throw new Error("sin evento");
      // Alterar el evento exige saltear el append-only (como un atacante con acceso a la base).
      const tamper = async (detail: string): Promise<void> => {
        await prisma.$transaction([
          prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
          prisma.$executeRawUnsafe(
            `UPDATE audit_event SET detail = '${detail}'::jsonb WHERE id = '${target.id}'`,
          ),
        ]);
      };
      await tamper('{"resource": "tenant"}');
      const broken = bodyOf(await admin.post(`${audit()}/verify`, {}).expect(200));
      expect(broken).toMatchObject({ ok: false, code: "HASH_MISMATCH" });
      await tamper("{}");
      expect(bodyOf(await admin.post(`${audit()}/verify`, {}).expect(200)).ok).toBe(true);
    });
  });
});
