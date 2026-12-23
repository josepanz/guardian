// Prepara la DEMO LOCAL para el recorrido: habilita el autoregistro (`settings.registration.enabled`)
// del tenant `demo` (no hay pantalla de admin para eso: solo la configuración del tenant). Idempotente.
// Uso: node demo-prepare.mjs [tenantSlug=demo]
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const slug = process.argv[2] ?? "demo";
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
  const settings =
    typeof tenant.settings === "object" && tenant.settings !== null ? tenant.settings : {};
  const registration = { ...(settings.registration ?? {}), enabled: true };
  await prisma.tenant.update({
    where: { id: tenant.id },
    data: { settings: { ...settings, registration } },
  });
  console.log(`autoregistro habilitado en ${slug}`);
} finally {
  await prisma.$disconnect();
}
