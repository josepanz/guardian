// Integración con PostgreSQL REAL de `guardian-seed`: crea el tenant de plataforma y el primer
// administrador, es idempotente, no pisa lo existente (ni la contraseña), completa los permisos que
// falten, no resucita lo borrado, deja actor `system:guardian-seed` en la auditoría de datos y la CLI
// compilada respeta los códigos de salida y la confirmación en producción.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { verifyPassword } from "@josepanz/guardian-core";
import { PrismaClient } from "@prisma/client";
import { runSeed, SeedConflictError } from "../../src/cli/seed-run";
import { resolveSeedPlan } from "../../src/cli/seed-settings";
import {
  ADMIN_PERMISSIONS,
  PLATFORM_PERMISSIONS,
} from "../../src/modules/authz/permission-catalog";
import { schemaOf } from "../support/app";

const url = process.env.TEST_DATABASE_URL;
const PASSWORD = "una-clave-larga-y-unica-2026";
const ENV = {
  GUARDIAN_SEED_ADMIN_EMAIL: "root@example.com",
  GUARDIAN_SEED_ADMIN_PASSWORD: PASSWORD,
  ISSUER_URL: "https://auth.example.com",
  ADMIN_CONSOLE_URL: "https://console.example.com",
  LOGIN_UI_URL: "https://login.example.com",
};
const plan = (over: Record<string, string> = {}) =>
  resolveSeedPlan({ ...ENV, ...over }, { dryRun: false });

describe.skipIf(url === undefined)("guardian-seed (PostgreSQL real)", () => {
  const prisma = new PrismaClient({ datasources: { db: { url: url ?? "" } } });

  beforeAll(async () => {
    const schema = schemaOf(url ?? "");
    const rows = await prisma.$queryRaw<{ tablename: string }[]>`
      SELECT tablename FROM pg_tables WHERE schemaname = ${schema} AND tablename <> '_prisma_migrations'`;
    const list = rows.map((r) => `"${schema}"."${r.tablename}"`).join(", ");
    await prisma.$transaction([
      prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
      prisma.$executeRawUnsafe(`TRUNCATE TABLE ${list} RESTART IDENTITY CASCADE`),
    ]);
  });
  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("primera corrida: tenant, fuente interna, admin con contraseña Argon2id, rol con TODO el catálogo y clientes BFF", async () => {
    const report = await runSeed(prisma, plan(), { ...ENV });
    expect(report).toEqual({
      tenant: "created",
      identitySource: "created",
      admin: "created",
      role: "created",
      permissionsGranted: ADMIN_PERMISSIONS.length + PLATFORM_PERMISSIONS.length,
      clientsCreated: 2,
    });
    const tenant = await prisma.tenant.findFirstOrThrow({ where: { slug: "platform" } });
    const user = await prisma.user.findFirstOrThrow({
      where: { tenantId: tenant.id, email: "root@example.com" },
      include: { credential: true },
    });
    expect(user.emailVerified).toBe(true);
    expect(user.credential?.passwordHash).toMatch(/^\$argon2id\$/);
    expect(await verifyPassword(user.credential?.passwordHash ?? "", PASSWORD)).toBe(true);
    const keys = (
      await prisma.rolePermission.findMany({
        where: { role: { tenantId: tenant.id } },
        include: { permission: true },
      })
    ).map((r) => r.permission.key);
    expect(keys.sort()).toEqual([...ADMIN_PERMISSIONS, ...PLATFORM_PERMISSIONS].sort());
    const clients = await prisma.client.findMany({ where: { tenantId: tenant.id } });
    expect(clients.map((c) => c.clientId).sort()).toEqual(["guardian-account", "guardian-console"]);
    expect(clients.find((c) => c.clientId === "guardian-console")?.redirectUris).toEqual([
      "https://console.example.com/v1/bff/callback",
    ]);
    // la auditoría de datos registra al seed como actor, sin la contraseña ni su hash
    const log = await prisma.$queryRaw<{ actor: string; table_name: string }[]>`
      SELECT actor, table_name FROM data_audit_log WHERE table_name IN ('tenant', 'user', 'role')`;
    expect(log.length).toBeGreaterThanOrEqual(3);
    expect(new Set(log.map((r) => r.actor))).toEqual(new Set(["system:guardian-seed"]));
    const everything = JSON.stringify(
      await prisma.$queryRaw`SELECT old_data, new_data FROM data_audit_log`,
      (_k, v: unknown) => (typeof v === "bigint" ? String(v) : v),
    );
    expect(everything).not.toContain(PASSWORD);
    expect(everything).not.toContain(user.credential?.passwordHash ?? "x");
  });

  it("segunda corrida: idempotente; no toca la contraseña, ni crea nada; en paralelo tampoco duplica", async () => {
    const before = await prisma.userCredential.findMany();
    const again = await runSeed(
      prisma,
      plan({ GUARDIAN_SEED_ADMIN_PASSWORD: "otra-clave-distinta-2027" }),
      { ...ENV },
    );
    expect(again).toEqual({
      tenant: "exists",
      identitySource: "exists",
      admin: "exists",
      role: "exists",
      permissionsGranted: 0,
      clientsCreated: 0,
    });
    expect((await prisma.userCredential.findMany())[0]?.passwordHash).toBe(before[0]?.passwordHash);
    const parallel = await Promise.all([
      runSeed(prisma, plan(), { ...ENV }),
      runSeed(prisma, plan(), { ...ENV }),
      runSeed(prisma, plan(), { ...ENV }),
    ]);
    expect(parallel.every((r) => r.tenant === "exists" && r.admin === "exists")).toBe(true);
    expect(await prisma.tenant.count()).toBe(1);
    expect(await prisma.user.count()).toBe(1);
    expect(await prisma.userRole.count()).toBe(1);
  });

  it("un permiso que falta en el rol admin se completa (reejecutar tras actualizar)", async () => {
    const role = await prisma.role.findFirstOrThrow({ where: { name: "admin" } });
    const link = await prisma.rolePermission.findFirstOrThrow({
      where: { roleId: role.id, permission: { key: "webhooks:*" } },
    });
    await prisma.rolePermission.deleteMany({
      where: { roleId: link.roleId, permissionId: link.permissionId },
    });
    const report = await runSeed(prisma, plan(), { ...ENV });
    expect(report.permissionsGranted).toBe(1);
    expect(report.role).toBe("exists");
  });

  it("un tenant o un admin con borrado lógico NO se resucita (conflicto explícito)", async () => {
    const tenant = await prisma.tenant.findFirstOrThrow({ where: { slug: "platform" } });
    await prisma.user.updateMany({
      where: { tenantId: tenant.id },
      data: { deletedAt: new Date() },
    });
    await expect(runSeed(prisma, plan(), { ...ENV })).rejects.toMatchObject({
      code: "ADMIN_DELETED",
    });
    await prisma.user.updateMany({ where: { tenantId: tenant.id }, data: { deletedAt: null } });
    await prisma.tenant.update({
      where: { id: tenant.id },
      data: { deletedAt: new Date(), status: "deleted" },
    });
    await expect(runSeed(prisma, plan(), { ...ENV })).rejects.toBeInstanceOf(SeedConflictError);
    await prisma.tenant.update({
      where: { id: tenant.id },
      data: { deletedAt: null, status: "active" },
    });
  });

  const cli = join(__dirname, "../../dist/cli/seed.js");
  const baseEnv = (extra: Record<string, string>): NodeJS.ProcessEnv => ({
    PATH: process.env.PATH,
    GUARDIAN_DATABASE_URL: url,
    GUARDIAN_ROOT_V1: "11".repeat(32),
    LOG_LEVEL: "error",
    ...extra,
  });
  const run = (extra: Record<string, string>, args: string[] = []) =>
    spawnSync(process.execPath, [cli, ...args], { env: baseEnv(extra), encoding: "utf8" });

  it.skipIf(!existsSync(cli))(
    "CLI compilada: exit 2 sin contraseña o sin confirmación en producción; 0 con --dry-run y al aplicar",
    () => {
      const noPass = run({ GUARDIAN_SEED_ADMIN_EMAIL: "cli@example.com" });
      expect(noPass.status).toBe(2);
      expect(noPass.stdout).toContain("GUARDIAN_SEED_ADMIN_PASSWORD");
      const prod = {
        NODE_ENV: "production",
        ISSUER_URL: "https://auth.example.com",
        LOGIN_UI_URL: "https://login.example.com",
        MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
        GUARDIAN_SEED_ADMIN_EMAIL: "cli@example.com",
        GUARDIAN_SEED_ADMIN_PASSWORD: PASSWORD,
        GUARDIAN_SEED_TENANT_SLUG: "cli-prod",
      };
      const unconfirmed = run(prod);
      expect(unconfirmed.status).toBe(2);
      expect(unconfirmed.stdout).toContain("confirmación");
      expect(unconfirmed.stdout).not.toContain(PASSWORD);
      const dry = run({ ...prod, GUARDIAN_SEED_CONFIRM: "cli-prod" }, ["--dry-run"]);
      expect(dry.status).toBe(0);
      expect(dry.stdout).not.toContain(PASSWORD);
      expect(dry.stdout).not.toContain("cli@example.com");
      expect(dry.stdout).toContain("Seed (dry-run): nada se escribió");
      // La variable equivale a la bandera; un valor inválido es error de uso.
      const dryEnv = run({
        ...prod,
        GUARDIAN_SEED_CONFIRM: "cli-prod",
        GUARDIAN_SEED_DRY_RUN: "true",
      });
      expect(dryEnv.status).toBe(0);
      expect(dryEnv.stdout).toContain('"dryRun":true');
      expect(dryEnv.stdout).not.toContain("Seed aplicado");
      const badEnv = run({
        ...prod,
        GUARDIAN_SEED_CONFIRM: "cli-prod",
        GUARDIAN_SEED_DRY_RUN: "yes",
      });
      expect(badEnv.status).toBe(2);
      expect(badEnv.stdout).toContain("GUARDIAN_SEED_DRY_RUN");
      const ok = run({ ...prod, GUARDIAN_SEED_CONFIRM: "cli-prod" });
      expect(ok.status).toBe(0);
      expect(ok.stdout).toContain('"tenant":"created"');
      expect(ok.stdout + ok.stderr).not.toContain(PASSWORD);
      const twice = run({ ...prod, GUARDIAN_SEED_CONFIRM: "cli-prod" });
      expect(twice.status).toBe(0);
      expect(twice.stdout).toContain('"tenant":"exists"');
      expect(run({}, ["--password", "x"]).status).toBe(2);
    },
  );
});
