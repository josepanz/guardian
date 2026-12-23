// Crea (idempotente) un SEGUNDO administrador de QA en la DEMO LOCAL para aprobar solicitudes de
// doble control (maker-checker) que pide qa.admin. Misma mecánica que qa.admin: usuario del tenant
// `demo` con el rol de sistema privilegiado. La contraseña se genera una vez y queda en
// `<carpeta de salida>/../.qa-admin2-password` (fuera del repo). Uso: node qa-admin2.mjs
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

const EMAIL = "qa.admin2@example.com";
const outDir = process.env.WALK_OUT_DIR ?? "D:\\guardian-qa\\recorrido\\capturas";
const passwordFile = join(outDir, "..", ".qa-admin2-password");
const envFile =
  process.env.WALK_DEMO_ENV ?? join(homedir(), "Documents", "guardian-demo", "demo.env");
const env = {};
for (const line of readFileSync(envFile, "utf8").split(/\r?\n/)) {
  const i = line.indexOf("=");
  if (i > 0) env[line.slice(0, i).trim()] = line.slice(i + 1).trim();
}
const serverDir =
  process.env.WALK_AUTH_SERVER_DIR ??
  new URL("../../../apps/auth-server/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const req = createRequire(join(serverDir, "package.json"));
const { PrismaClient } = req("@prisma/client");
const core = await import(pathToFileURL(req.resolve("@josepanz/guardian-core")).href);
const prisma = new PrismaClient({ datasourceUrl: env.GUARDIAN_DATABASE_URL });
try {
  const tenant = await prisma.tenant.findUnique({ where: { slug: "demo" } });
  if (!tenant) throw new Error("tenant demo no encontrado");
  if (!existsSync(passwordFile)) {
    mkdirSync(dirname(passwordFile), { recursive: true });
    writeFileSync(passwordFile, `Qa2-${randomBytes(12).toString("base64url")}-2026`);
  }
  const password = readFileSync(passwordFile, "utf8").trim();
  const existing = await prisma.user.findFirst({ where: { tenantId: tenant.id, email: EMAIL } });
  if (existing === null) {
    const source = await prisma.identitySource.findFirst({
      where: { tenantId: tenant.id, name: "internal", deletedAt: null },
    });
    const role = await prisma.role.findFirst({
      where: { tenantId: tenant.id, system: true, privileged: true, deletedAt: null },
    });
    const user = await prisma.user.create({
      data: {
        tenantId: tenant.id,
        identitySourceId: source.id,
        email: EMAIL,
        emailVerified: true,
        displayName: "QA Admin 2",
        credential: { create: { passwordHash: await core.hashPassword(password) } },
      },
    });
    await prisma.tenantMembership.create({ data: { tenantId: tenant.id, userId: user.id } });
    await prisma.userRole.create({
      data: { userId: user.id, roleId: role.id, tenantId: tenant.id, assignedBy: "qa" },
    });
    console.log(`creado ${EMAIL}`);
  } else console.log(`ya existe ${EMAIL}`);
} finally {
  await prisma.$disconnect();
}
