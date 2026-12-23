// Integración con PostgreSQL real: atributos extensibles (oleada 22a) de punta a punta. Verifica lo que el
// fake no puede: el trigger de auditoría de datos muestra el cambio de `attributes` (columna cambiada y
// diff) con los valores `pii` enmascarados, los CHECK de la base (objeto JSON y tope de tamaño) y el
// único parcial de las definiciones vivas.
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { seedAdminTenant, tokenFor, type AdminTenant } from "../support/admin-fixtures";
import { api } from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

interface LogRow {
  operation: string;
  changed_columns: string[];
  old_data: { attributes?: Record<string, unknown> } | null;
  new_data: { attributes?: Record<string, unknown> } | null;
}

const label = { es: "E", en: "L", pt: "R" };

describe.skipIf(!REAL_DB)("atributos extensibles (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;
  const base = (): string => `/v1/admin/tenants/${a.tenant.publicId}`;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "attrreal");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    await admin
      .post(`${base()}/attribute-definitions`, {
        entity: "user",
        key: "area",
        label,
        type: "string",
      })
      .expect(201);
    await admin
      .post(`${base()}/attribute-definitions`, {
        entity: "user",
        key: "doc",
        label,
        type: "string",
        pii: true,
      })
      .expect(201);
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("el diff de la auditoría de datos muestra el cambio de attributes y enmascara los pii", async () => {
    const created = bodyOf(
      await admin
        .post(`${base()}/users`, {
          email: "real@attrreal.example.com",
          attributes: { area: "ventas", doc: "12345678" },
        })
        .expect(201),
    );
    await admin
      .patch(`${base()}/users/${String(created.id)}`, {
        attributes: { area: "compras", doc: "99999999" },
      })
      .expect(200);
    const rows = await prisma.$queryRaw<LogRow[]>`
      SELECT operation, changed_columns, old_data, new_data FROM data_audit_log
      WHERE table_name = 'user' AND record_public_id = ${String(created.id)} ORDER BY seq`;
    expect(rows.map((r) => r.operation)).toEqual(["I", "U"]);
    const upd = rows[1];
    expect(upd?.changed_columns).toContain("attributes");
    expect(upd?.old_data?.attributes).toEqual({ area: "ventas", doc: "***" });
    expect(upd?.new_data?.attributes).toEqual({ area: "compras", doc: "***" });
    // el valor personal no quedó en NINGUNA fila del log
    const leaked = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM data_audit_log
      WHERE old_data::text LIKE '%12345678%' OR new_data::text LIKE '%99999999%' OR new_data::text LIKE '%12345678%'`;
    expect(Number(leaked[0]?.n)).toBe(0);
  });

  it("la base rechaza attributes que no es un objeto o pasa del tope, aunque se salte la API", async () => {
    const uid = (
      await prisma.user.findFirstOrThrow({ where: { email: "real@attrreal.example.com" } })
    ).id;
    await expect(
      prisma.$executeRawUnsafe(`UPDATE "user" SET attributes = '[1,2]'::jsonb WHERE id = '${uid}'`),
    ).rejects.toThrow(/user_attributes_check|check constraint/i);
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE "user" SET attributes = '"texto"'::jsonb WHERE id = '${uid}'`,
      ),
    ).rejects.toThrow(/check constraint/i);
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE "user" SET attributes = jsonb_build_object('x', repeat('a', 9000)) WHERE id = '${uid}'`,
      ),
    ).rejects.toThrow(/check constraint/i);
    await prisma.$executeRawUnsafe(
      `UPDATE "user" SET attributes = '{"area":"ok"}'::jsonb WHERE id = '${uid}'`,
    );
  });

  it("el único parcial deja reutilizar la clave tras la baja y 409 con una viva", async () => {
    const def = { entity: "role", key: "criticidad", label, type: "integer" };
    const first = bodyOf(await admin.post(`${base()}/attribute-definitions`, def).expect(201));
    await admin.post(`${base()}/attribute-definitions`, def).expect(409);
    await admin.delete(`${base()}/attribute-definitions/${String(first.id)}`).expect(204);
    await admin.post(`${base()}/attribute-definitions`, def).expect(201);
    await admin.post(`${base()}/attribute-definitions/${String(first.id)}/restore`).expect(409);
  });

  it("un valor guardado como texto se lee y se filtra como texto (sin interpretarse)", async () => {
    const evil = '\'; DROP TABLE "user"; --';
    const created = bodyOf(
      await admin
        .post(`${base()}/users`, { email: "inj@attrreal.example.com", attributes: { area: evil } })
        .expect(201),
    );
    expect((created.attributes as Record<string, unknown>).area).toBe(evil);
    const still = await prisma.$queryRaw<{ n: bigint }[]>`SELECT count(*) AS n FROM "user"`;
    expect(Number(still[0]?.n)).toBeGreaterThan(0);
  });

  it("el filtro por atributo usa parámetros: ni el valor ni una clave no declarada llegan a SQL", async () => {
    const q = (k: string, v: string) =>
      admin.get(
        `${base()}/users?attrKey=${encodeURIComponent(k)}&attrValue=${encodeURIComponent(v)}`,
      );
    const hit = bodyOf(await q("area", '\'; DROP TABLE "user"; --').expect(200));
    expect((hit.items as { email: string }[]).map((u) => u.email)).toEqual([
      "inj@attrreal.example.com",
    ]);
    expect(bodyOf(await q("area", "no-existe").expect(200)).items).toEqual([]);
    expect((await q("area' OR 1=1 --", "x")).status).toBe(422);
    expect((await q("noexiste", "x")).status).toBe(422);
  });
});
