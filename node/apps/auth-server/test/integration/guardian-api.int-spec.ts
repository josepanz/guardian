// Integración con PostgreSQL real: el contrato de lectura estable `guardian_api` (oleada 22b). Verifica
// que las vistas `*_v1` existen con EXACTAMENTE las columnas contratadas (instantánea), que ninguna
// expone columnas sensibles, y que el rol `guardian_reader` solo puede leerlas: no ve las tablas
// internas, no escribe, no crea objetos. Requiere TEST_DATABASE_URL (la CI lo provee).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { PrismaClient } from "@prisma/client";

const url = process.env.TEST_DATABASE_URL;
const schemaOf = (u: string): string => new URL(u).searchParams.get("schema") ?? "public";

/** Instantánea del contrato `v1`: cambiarla es un cambio de contrato (debe ser `v2`). */
const CONTRACT: Readonly<Record<string, readonly string[]>> = {
  users_v1: [
    "id",
    "public_id",
    "tenant_id",
    "tenant_public_id",
    "email",
    "email_verified",
    "display_name",
    "status",
    "attributes",
    "created_at",
    "updated_at",
    "deleted_at",
  ],
  tenants_v1: [
    "id",
    "public_id",
    "slug",
    "name",
    "status",
    "attributes",
    "created_at",
    "updated_at",
    "deleted_at",
  ],
  memberships_v1: [
    "tenant_id",
    "tenant_public_id",
    "user_id",
    "user_public_id",
    "attributes",
    "created_at",
  ],
  roles_v1: [
    "id",
    "public_id",
    "tenant_id",
    "tenant_public_id",
    "name",
    "description",
    "status",
    "is_system",
    "attributes",
    "created_at",
    "updated_at",
    "deleted_at",
  ],
  user_roles_v1: [
    "user_id",
    "user_public_id",
    "role_id",
    "role_public_id",
    "tenant_id",
    "expires_at",
    "created_at",
  ],
  clients_v1: [
    "id",
    "public_id",
    "tenant_id",
    "tenant_public_id",
    "client_id",
    "name",
    "type",
    "application_type",
    "status",
    "attributes",
    "created_at",
    "updated_at",
    "deleted_at",
  ],
  resources_v1: [
    "id",
    "public_id",
    "tenant_id",
    "tenant_public_id",
    "identifier",
    "name",
    "description",
    "status",
    "attributes",
    "created_at",
    "updated_at",
    "deleted_at",
  ],
};

const SENSITIVE =
  /hash|secret|totp|token|password|ciphertext|signature|checksum|private|salt|pepper|otp|recovery|credential|key_material|settings|config|mapped_claims|redirect/i;

describe.skipIf(url === undefined)("contrato de lectura guardian_api (PostgreSQL real)", () => {
  const prisma = new PrismaClient({ datasources: { db: { url: url ?? "" } } });
  const source = schemaOf(url ?? "");
  const tag = `w22api${String(Date.now())}`;
  let api = "guardian_api";
  let readerExists = false;
  let userPublicId = "";

  beforeAll(async () => {
    const rows = await prisma.$queryRaw<{ nspname: string }[]>`
      SELECT nspname FROM pg_namespace
      WHERE obj_description(oid, 'pg_namespace') = ${`guardian-api-contract:${source}`}`;
    expect(rows).toHaveLength(1);
    api = rows[0]?.nspname ?? api;
    const role = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM pg_roles WHERE rolname = 'guardian_reader'`;
    readerExists = Number(role[0]?.n ?? 0) === 1;

    const tenant = await prisma.tenant.create({
      data: { slug: tag, name: "Contrato", attributes: { plan: "a" } },
    });
    const user = await prisma.user.create({
      data: {
        tenantId: tenant.id,
        email: `u@${tag}.example.com`,
        displayName: "U",
        attributes: { department: "ventas" },
      },
    });
    userPublicId = user.publicId;
    await prisma.userCredential.create({
      data: { userId: user.id, passwordHash: "$argon2id$secreto" },
    });
    await prisma.tenantMembership.create({
      data: { tenantId: tenant.id, userId: user.id, attributes: { cost_center: "CC1" } },
    });
    const role2 = await prisma.role.create({ data: { tenantId: tenant.id, name: "lector" } });
    await prisma.userRole.create({
      data: { userId: user.id, roleId: role2.id, tenantId: tenant.id },
    });
    await prisma.client.create({
      data: { tenantId: tenant.id, clientId: `cl_${tag}`, name: "App", type: "public" },
    });
    await prisma.resourceServer.create({
      data: { tenantId: tenant.id, identifier: `https://api.example.com/${tag}`, name: "API" },
    });
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  /** Ejecuta `sql` como `guardian_reader` (SET LOCAL ROLE dentro de una transacción). */
  async function asReader<T>(sql: string): Promise<T> {
    return prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe("SET LOCAL ROLE guardian_reader");
      return (await tx.$queryRawUnsafe(sql)) as T;
    });
  }

  it("las vistas existen con exactamente las columnas contratadas (v1)", async () => {
    const cols = await prisma.$queryRaw<{ table_name: string; column_name: string }[]>`
      SELECT table_name, column_name FROM information_schema.columns
      WHERE table_schema = ${api} ORDER BY table_name, ordinal_position`;
    const byView = new Map<string, string[]>();
    for (const c of cols)
      byView.set(c.table_name, [...(byView.get(c.table_name) ?? []), c.column_name]);
    expect(Object.fromEntries(byView)).toEqual(CONTRACT);
    const kinds = await prisma.$queryRaw<{ table_name: string }[]>`
      SELECT table_name FROM information_schema.views WHERE table_schema = ${api}`;
    expect(kinds.map((k) => k.table_name).sort()).toEqual(Object.keys(CONTRACT).sort());
  });

  it("ninguna vista expone columnas sensibles", () => {
    const leaks = Object.entries(CONTRACT).flatMap(([view, cols]) =>
      cols.filter((c) => SENSITIVE.test(c)).map((c) => `${view}.${c}`),
    );
    expect(leaks).toEqual([]);
  });

  it("el contenido de las vistas no trae hashes: la fila del usuario no incluye su credencial", async () => {
    const rows = await prisma.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT * FROM "${api}".users_v1 WHERE tenant_public_id IN (SELECT public_id FROM tenant WHERE slug = '${tag}')`,
    );
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain("argon2id");
    expect(rows[0]?.attributes).toEqual({ department: "ventas" });
  });

  it("guardian_reader lee las vistas con los atributos", async (ctx) => {
    if (!readerExists) ctx.skip();
    const users = await asReader<{ email: string; attributes: unknown }[]>(
      `SELECT email, attributes FROM "${api}".users_v1 WHERE email = 'u@${tag}.example.com'`,
    );
    expect(users).toEqual([
      { email: `u@${tag}.example.com`, attributes: { department: "ventas" } },
    ]);
    for (const view of Object.keys(CONTRACT)) {
      await asReader(`SELECT count(*) FROM "${api}".${view}`);
    }
    const m = await asReader<{ attributes: unknown }[]>(
      `SELECT attributes FROM "${api}".memberships_v1 WHERE user_public_id = '${userPublicId}'`,
    );
    expect(m).toEqual([{ attributes: { cost_center: "CC1" } }]);
  });

  it("guardian_reader NO puede leer las tablas internas", async (ctx) => {
    if (!readerExists) ctx.skip();
    for (const table of [
      "user",
      "user_credential",
      "audit_event",
      "client_secret",
      "signing_key",
      "tenant",
      "mfa_factor",
      "data_audit_log",
      "refresh_token",
    ]) {
      await expect(asReader(`SELECT 1 FROM "${source}"."${table}" LIMIT 1`), table).rejects.toThrow(
        /permission denied/i,
      );
    }
  });

  it("guardian_reader NO puede escribir ni crear objetos", async (ctx) => {
    if (!readerExists) ctx.skip();
    const writes = [
      `INSERT INTO "${api}".tenants_v1 (id, slug) VALUES (gen_random_uuid(), 'x')`,
      `UPDATE "${api}".users_v1 SET email = 'x'`,
      `DELETE FROM "${api}".users_v1`,
      `UPDATE "${source}"."user" SET email = 'x'`,
      `DELETE FROM "${source}"."user"`,
      `CREATE TABLE "${api}".intruso (id int)`,
      `CREATE TABLE "${source}".intruso (id int)`,
      `TRUNCATE "${source}"."user"`,
    ];
    for (const sql of writes) {
      await expect(asReader(sql), sql).rejects.toThrow(
        /permission denied|cannot (insert|update|delete)|no existe|does not exist/i,
      );
    }
  });

  it("la migración es idempotente y tolerante: volver a correr el SQL no falla ni duplica", async () => {
    const before = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM information_schema.views WHERE table_schema = ${api}`;
    // El rol ya existe y las vistas también: re-ejecutar el cuerpo de la migración debe ser inocuo.
    const sql = readFileSync(
      join(__dirname, "../../prisma/migrations/20270107000200_guardian_api_views/migration.sql"),
      "utf8",
    );
    await prisma.$transaction(async (tx) => {
      if (source !== "public") await tx.$executeRawUnsafe(`SET LOCAL search_path TO "${source}"`);
      await tx.$executeRawUnsafe(sql);
    });
    const after = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM information_schema.views WHERE table_schema = ${api}`;
    expect(after[0]?.n).toBe(before[0]?.n);
  });
});
