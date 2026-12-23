// Emite un token de un solo uso (verificación de email o reset de contraseña) para un usuario de la
// DEMO LOCAL y lo imprime por stdout. El proveedor de notificaciones `console` nunca escribe los
// códigos en el log (por diseño), así que el recorrido genera el valor igual que el servidor
// (HMAC con la master key de desarrollo) y lo inserta en la base de la demo. Solo para entornos
// efímeros: necesita GUARDIAN_ROOT_V1 y la URL de la base, que salen del env de la demo.
// Uso: node issue-token.mjs <email> <email_verification|password_reset> [tenantSlug=demo]
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [email, purpose, tenantSlug = "demo"] = process.argv.slice(2);
if (email === undefined || !["email_verification", "password_reset"].includes(purpose ?? "")) {
  console.error("uso: issue-token.mjs <email> <email_verification|password_reset> [tenant]");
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
const req = createRequire(join(serverDir, "package.json"));
const { PrismaClient } = req("@prisma/client");
const core = await import(pathToFileURL(req.resolve("@josepanz/guardian-core")).href);

const KIND = { email_verification: "email-verification", password_reset: "password-reset" };
const TTL_MS = 30 * 60 * 1000;
const prisma = new PrismaClient({ datasourceUrl: env.GUARDIAN_DATABASE_URL });
try {
  const tenant = await prisma.tenant.findUnique({ where: { slug: tenantSlug } });
  const user = tenant && (await prisma.user.findFirst({ where: { tenantId: tenant.id, email } }));
  if (!user) throw new Error(`usuario ${email} no encontrado en ${tenantSlug}`);
  const materials = await new core.EnvMasterKeyProvider({ env, onWarn: () => {} }).load();
  const ring = new core.KeyRing(materials);
  const version = ring.activeVersion();
  const token = core.randomToken(32);
  const key = ring.derive("session", version, [`kind:${KIND[purpose]}`], "issue");
  const tokenHash = core.b64uEncode(core.hmacSha256(key, core.lp(token)));
  core.wipe(key);
  await prisma.userToken.updateMany({
    where: { userId: user.id, purpose, usedAt: null },
    data: { usedAt: new Date() },
  });
  await prisma.userToken.create({
    data: {
      tenantId: tenant.id,
      userId: user.id,
      purpose,
      tokenHash,
      masterKeyVersion: version,
      expiresAt: new Date(Date.now() + TTL_MS),
    },
  });
  process.stdout.write(token);
} finally {
  await prisma.$disconnect();
}
