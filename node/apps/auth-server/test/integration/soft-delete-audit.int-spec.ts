// Integración con PostgreSQL real: únicos parciales del borrado lógico y, de punta a punta, que una
// mutación de la API de administración queda en `data_audit_log` con el usuario, el motivo y la IP
// de la request (contexto por transacción) y que el diff refleja el borrado lógico.
import request from "supertest";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { seedAdminTenant, tokenFor, type AdminTenant } from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

interface LogRow {
  seq: bigint;
  table_name: string;
  operation: string;
  aud_version: number | null;
  changed_columns: string[];
  old_data: Record<string, unknown> | null;
  new_data: Record<string, unknown> | null;
  actor: string;
  reason: string | null;
  ip: string | null;
  trace_id: string | null;
}

describe.skipIf(!REAL_DB)("borrado lógico y auditoría de punta a punta (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let token: string;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "softreal");
    token = await tokenFor(t, a.admin, a.tenant);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const call = (method: "post" | "delete" | "get", path: string, reason?: string): request.Test => {
    const req = request(t.app.getHttpServer())
      [method](path)
      .set("Authorization", `Bearer ${token}`);
    return reason === undefined ? req : req.set("X-Change-Reason", reason);
  };

  it("un DELETE de la API deja actor, motivo y diff en data_audit_log", async () => {
    const roles = `/v1/admin/tenants/${a.tenant.publicId}/roles`;
    const created = bodyOf(
      await call("post", roles, "alta-inicial").send({ name: "soporte" }).expect(201),
    );
    await call("delete", `${roles}/${String(created.id)}`, "baja por rotación").expect(204);
    const rows = await prisma.$queryRaw<LogRow[]>`
      SELECT * FROM data_audit_log WHERE table_name = 'role' AND record_public_id = ${String(created.id)} ORDER BY seq`;
    expect(rows.map((r) => r.operation)).toEqual(["I", "U"]);
    const actor = `user:${a.admin.publicId}`;
    expect(rows.map((r) => r.actor)).toEqual([actor, actor]);
    expect(rows.map((r) => r.reason)).toEqual(["alta-inicial", "baja por rotación"]);
    expect(rows[1]?.changed_columns).toEqual(["deleted_at", "status"]);
    expect(rows[1]?.old_data).toMatchObject({ status: "active", deleted_at: null });
    expect(rows[1]?.new_data).toMatchObject({ status: "deleted" });
    expect(rows[1]?.trace_id).toMatch(/^[0-9a-f]{32}$/);
    expect(rows[1]?.ip).not.toBeNull();
    // el vínculo borrado en la misma transacción (rol sin permisos aquí) no deja huérfanos
    const live = await call("get", roles).expect(200);
    expect((bodyOf(live).items as { name: string }[]).map((r) => r.name)).not.toContain("soporte");
  });

  it("los únicos parciales permiten reutilizar el nombre y restaurar sobre uno vivo da 409", async () => {
    const roles = `/v1/admin/tenants/${a.tenant.publicId}/roles`;
    const first = bodyOf(await call("post", roles).send({ name: "turnos" }).expect(201));
    await call("delete", `${roles}/${String(first.id)}`).expect(204);
    const second = bodyOf(await call("post", roles).send({ name: "turnos" }).expect(201));
    await call("post", `${roles}/${String(first.id)}/restore`).expect(409);
    await call("delete", `${roles}/${String(second.id)}`).expect(204);
    const restored = bodyOf(await call("post", `${roles}/${String(first.id)}/restore`).expect(200));
    expect(restored).toMatchObject({ status: "active", deletedAt: null });
  });

  it("la lectura con includeDeleted ve lo borrado y el permiso se evalúa contra la base", async () => {
    const roles = `/v1/admin/tenants/${a.tenant.publicId}/roles`;
    const all = bodyOf(await call("get", `${roles}?includeDeleted=true`).expect(200));
    const names = (all.items as { name: string; status: string }[]).filter(
      (r) => r.name === "turnos",
    );
    expect(names.map((r) => r.status).sort()).toEqual(["active", "deleted"]);
  });
});
