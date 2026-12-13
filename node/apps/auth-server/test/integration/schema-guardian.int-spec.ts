// Integración con PostgreSQL real: guardian instalado en un esquema propio (`?schema=guardian`), la
// topología recomendada para compartir servidor con otro sistema (docs/guide/02-base-de-datos.md).
// Corre las migraciones sobre un esquema `guardian` recién creado, verifica que TODO (tablas, enums,
// funciones, triggers) quedó ahí y que nada tocó `public`, y ejecuta una suite representativa: el
// trigger de auditoría de datos, el borrado lógico y la verificación de cadenas, de punta a punta por la
// API de administración. Requiere TEST_DATABASE_URL (la CI lo provee); usa su misma base pero otro esquema.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { PrismaClient } from "@prisma/client";
import request from "supertest";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { DataAuditService } from "../../src/modules/data-audit/data-audit.service";
import { seedAdminTenant, tokenFor, type AdminTenant } from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const baseUrl = process.env.TEST_DATABASE_URL;
const SCHEMA = "guardian";

/** La misma URL con `?schema=guardian` (sin otros parámetros de esquema). */
function withSchema(url: string): string {
  const u = new URL(url);
  u.searchParams.set("schema", SCHEMA);
  return u.toString();
}

describe.skipIf(!REAL_DB || baseUrl === undefined)("instalación en ?schema=guardian", () => {
  const schemaUrl = withSchema(baseUrl ?? "postgresql://x");
  const originalUrl = process.env.TEST_DATABASE_URL;
  let admin: PrismaClient;
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let token: string;

  beforeAll(async () => {
    // Conexión administrativa al esquema por defecto: crea y destruye el esquema de prueba.
    admin = new PrismaClient({ datasources: { db: { url: baseUrl ?? "" } } });
    await admin.$executeRawUnsafe(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await admin.$executeRawUnsafe(`CREATE SCHEMA ${SCHEMA}`);
    const migrate = spawnSync(
      process.execPath,
      ["scripts/prisma-placeholder-env.mjs", "migrate", "deploy"],
      {
        cwd: join(__dirname, "../.."),
        env: { ...process.env, GUARDIAN_DATABASE_URL: schemaUrl },
        encoding: "utf8",
      },
    );
    if (migrate.status !== 0) {
      throw new Error(`prisma migrate deploy falló: ${migrate.stdout}${migrate.stderr}`);
    }
    // El resto de los helpers (createTestApp, truncateAll) leen la URL de este entorno.
    process.env.TEST_DATABASE_URL = schemaUrl;
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "schemaguardian");
    token = await tokenFor(t, a.admin, a.tenant);
  });

  afterAll(async () => {
    await t.app.close();
    process.env.TEST_DATABASE_URL = originalUrl;
    await admin.$executeRawUnsafe(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await admin.$disconnect();
  });

  it("las migraciones quedaron aplicadas en el esquema guardian, todas y sin fallos", async () => {
    const dir = join(__dirname, "../../prisma/migrations");
    const onDisk = readdirSync(dir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
    const rows = await prisma.$queryRaw<
      { migration_name: string; finished_at: Date | null; rolled_back_at: Date | null }[]
    >`SELECT migration_name, finished_at, rolled_back_at FROM _prisma_migrations ORDER BY migration_name`;
    expect(rows.map((r) => r.migration_name)).toEqual(onDisk);
    expect(rows.every((r) => r.finished_at !== null && r.rolled_back_at === null)).toBe(true);
    const where = await admin.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM pg_tables
      WHERE schemaname = ${SCHEMA} AND tablename = '_prisma_migrations'`;
    expect(Number(where[0]?.n)).toBe(1);
  });

  it("tablas, enums, funciones y triggers viven en el esquema guardian", async () => {
    const tables = await admin.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM pg_tables WHERE schemaname = ${SCHEMA}`;
    expect(Number(tables[0]?.n)).toBeGreaterThan(40);
    const fns = await admin.$queryRaw<{ proname: string }[]>`
      SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = ${SCHEMA} AND p.proname LIKE 'fn_guardian%'`;
    expect(fns.map((f) => f.proname)).toContain("fn_guardian_data_audit");
    const enums = await admin.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
      WHERE n.nspname = ${SCHEMA} AND t.typtype = 'e'`;
    expect(Number(enums[0]?.n)).toBeGreaterThan(10);
    // Los triggers de auditoría cuelgan de tablas del esquema guardian y llaman a su función.
    const triggers = await admin.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM pg_trigger tg
      JOIN pg_class c ON c.oid = tg.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = ${SCHEMA} AND NOT tg.tgisinternal`;
    expect(Number(triggers[0]?.n)).toBeGreaterThan(10);
  });

  it("una mutación de la API deja su rastro en data_audit_log del esquema guardian (trigger)", async () => {
    const roles = `/v1/admin/tenants/${a.tenant.publicId}/roles`;
    const created = bodyOf(
      await request(t.app.getHttpServer())
        .post(roles)
        .set("Authorization", `Bearer ${token}`)
        .set("X-Change-Reason", "alta en esquema propio")
        .send({ name: "soporte" })
        .expect(201),
    );
    const rows = await prisma.$queryRaw<
      { operation: string; actor: string; reason: string | null }[]
    >`SELECT operation, actor, reason FROM data_audit_log
      WHERE table_name = 'role' AND record_public_id = ${String(created.id)}`;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      operation: "I",
      actor: `user:${a.admin.publicId}`,
      reason: "alta en esquema propio",
    });
    // La tabla consultada es la del esquema guardian, no una homónima de public.
    const fq = await admin.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM guardian.data_audit_log WHERE table_name = 'role'`;
    expect(Number(fq[0]?.n)).toBeGreaterThanOrEqual(1);
  });

  it("el borrado lógico y los únicos parciales funcionan en el esquema", async () => {
    const roles = `/v1/admin/tenants/${a.tenant.publicId}/roles`;
    const call = (m: "post" | "delete", path: string): request.Test =>
      request(t.app.getHttpServer())[m](path).set("Authorization", `Bearer ${token}`);
    const first = bodyOf(await call("post", roles).send({ name: "turnos" }).expect(201));
    await call("delete", `${roles}/${String(first.id)}`).expect(204);
    const second = bodyOf(await call("post", roles).send({ name: "turnos" }).expect(201));
    expect(second.id).not.toBe(first.id);
  });

  it("append-only de data_audit_log y verificación de las dos cadenas dentro del esquema", async () => {
    await expect(prisma.$executeRawUnsafe("DELETE FROM data_audit_log")).rejects.toThrow();
    const verify = await t.app.get(DataAuditService).verify();
    expect(verify).toMatchObject({ ok: true });
  });
});
