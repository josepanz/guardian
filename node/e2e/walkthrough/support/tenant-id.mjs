// Imprime el id público de un tenant de la DEMO LOCAL por su slug (para las pruebas de permisos entre
// tenants). Uso: node tenant-id.mjs <slug>
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const slug = process.argv[2];
if (!slug) {
  console.error("uso: tenant-id.mjs <slug>");
  process.exit(2);
}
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
const { PrismaClient } = createRequire(join(serverDir, "package.json"))("@prisma/client");
const prisma = new PrismaClient({ datasourceUrl: env.GUARDIAN_DATABASE_URL });
try {
  const tenant = await prisma.tenant.findUnique({ where: { slug } });
  if (!tenant) throw new Error(`tenant ${slug} no encontrado`);
  process.stdout.write(tenant.publicId);
} finally {
  await prisma.$disconnect();
}
