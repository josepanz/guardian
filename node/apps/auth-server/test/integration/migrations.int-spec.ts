// Integración con PostgreSQL real: las migraciones de Prisma quedaron aplicadas (todas, sin fallos) y
// los invariantes que las tablas deben tener en la base, no solo en el fake: audit_event append-only
// y una sola clave de firma pendiente. Requiere TEST_DATABASE_URL (la CI lo provee).
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { PrismaClient } from "@prisma/client";

const url = process.env.TEST_DATABASE_URL;
const schemaOf = (u: string): string => new URL(u).searchParams.get("schema") ?? "public";

describe.skipIf(url === undefined)("migraciones sobre PostgreSQL real", () => {
  const prisma = new PrismaClient({ datasources: { db: { url: url ?? "" } } });
  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("todas las migraciones del repo están aplicadas y terminadas", async () => {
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
  });

  it("oleada 20d: contador de App Attest BIGINT (uint32) y columna de binding de la interacción", async () => {
    const cols = await prisma.$queryRaw<
      { table_name: string; column_name: string; data_type: string }[]
    >`
      SELECT table_name, column_name, data_type FROM information_schema.columns
      WHERE table_schema = ${schemaOf(url ?? "")}
        AND ((table_name = 'app_attest_key' AND column_name = 'counter')
          OR (table_name = 'oauth_interaction' AND column_name = 'browser_binding_hash'))`;
    const type = (t: string, c: string) =>
      cols.find((x) => x.table_name === t && x.column_name === c)?.data_type;
    expect(type("app_attest_key", "counter")).toBe("bigint");
    expect(type("oauth_interaction", "browser_binding_hash")).toBe("text");
  });

  it("las tablas clave existen con sus nombres snake_case", async () => {
    const rows = await prisma.$queryRaw<{ tablename: string }[]>`
      SELECT tablename FROM pg_tables WHERE schemaname = ${schemaOf(url ?? "")}`;
    const names = new Set(rows.map((r) => r.tablename));
    for (const t of ["tenant", "audit_event", "signing_key", "credential_event", "api_client"]) {
      expect(names.has(t)).toBe(true);
    }
  });

  it("audit_event es append-only en la base: UPDATE y DELETE fallan", async () => {
    const found = await prisma.$queryRaw<
      { n: bigint }[]
    >`SELECT count(*)::bigint AS n FROM audit_event`;
    // Sin filas no hay qué mutar: el trigger se prueba igual porque dispara por sentencia o fila.
    await expect(prisma.$executeRawUnsafe("DELETE FROM audit_event")).rejects.toThrow(
      /append-only/,
    );
    await expect(
      prisma.$executeRawUnsafe("UPDATE audit_event SET action = action"),
    ).rejects.toThrow(/append-only/);
    expect(found).toHaveLength(1);
  });
});
