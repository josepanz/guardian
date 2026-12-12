// Prepara datos para los e2e de navegador sobre la base ya migrada y sembrada: crea un sitio de captcha
// en el tenant demo (hosts permitidos: localhost, el origen de la pagina de prueba) y escribe su sitekey en node/e2e/.state.json.
// Tambien deja listos dos usuarios de prueba de "Mi cuenta" (contrasena conocida y sin factores, para que
// cada corrida arranque limpia) y habilita el login con passkey en el tenant demo.
// Usa el contexto de aplicacion de Nest compilado (dist), sin HTTP. No escribe secretos: el `secret` del
// sitio se descarta.
require("reflect-metadata");
const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { NestFactory } = require("@nestjs/core");
const { AppModule } = require("../dist/app.module");
const { PrismaService } = require("../dist/core/prisma/prisma.service");
const { CaptchaSiteService } = require("../dist/modules/captcha/captcha-site.service");
const { hashPassword } = require("@josepanz/guardian-core");

const E2E_PASSWORD = "Account-e2e-0001-pass";
const E2E_USERS = ["mi-cuenta@example.com", "passkey@example.com"];

/** Usuario de prueba: contrasena conocida, sin factores, sin sesiones (idempotente entre corridas). */
async function resetUser(prisma, tenant, source, email) {
  let user = await prisma.user.findFirst({ where: { tenantId: tenant.id, email } });
  if (user === null) {
    user = await prisma.user.create({
      data: {
        tenantId: tenant.id,
        identitySourceId: source.id,
        email,
        emailVerified: true,
        displayName: "Usuario e2e",
        status: "active",
      },
    });
    await prisma.tenantMembership.create({ data: { tenantId: tenant.id, userId: user.id } });
  }
  const passwordHash = await hashPassword(E2E_PASSWORD);
  await prisma.userCredential.upsert({
    where: { userId: user.id },
    create: { userId: user.id, passwordHash },
    update: { passwordHash, mustChange: false, passwordChangedAt: new Date() },
  });
  await prisma.user.update({
    where: { id: user.id },
    data: { status: "active", failedLoginCount: 0, lockedUntil: null },
  });
  await prisma.mfaFactor.deleteMany({ where: { userId: user.id } });
  await prisma.recoveryCode.deleteMany({ where: { userId: user.id } });
  const now = new Date();
  await prisma.session.updateMany({ where: { userId: user.id }, data: { revokedAt: now } });
  await prisma.ssoSession.updateMany({ where: { userId: user.id }, data: { revokedAt: now } });
}

async function main() {
  const app = await NestFactory.createApplicationContext(AppModule, { logger: false });
  try {
    const prisma = app.get(PrismaService);
    const tenant = await prisma.tenant.findUniqueOrThrow({ where: { slug: "demo" } });
    const user = await prisma.user.findFirstOrThrow({ where: { tenantId: tenant.id } });
    const admin = {
      userId: user.id,
      userPublicId: user.publicId,
      homeTenantId: tenant.id,
      tenantId: tenant.id,
      tenantPublicId: tenant.publicId,
      sessionId: undefined,
      ip: undefined,
    };
    const { site } = await app
      .get(CaptchaSiteService)
      .create(admin, { name: `e2e-browser-${String(Date.now())}`, allowedHosts: ["localhost"] });
    const source = await prisma.identitySource.findFirstOrThrow({
      where: { tenantId: tenant.id, kind: "internal" },
    });
    for (const email of E2E_USERS) await resetUser(prisma, tenant, source, email);
    await prisma.tenant.update({
      where: { id: tenant.id },
      data: { settings: { auth: { passkeyLogin: true } } },
    });
    const out = join(__dirname, "..", "..", "..", "e2e", ".state.json");
    writeFileSync(out, JSON.stringify({ siteKey: site.siteKey }));
    process.stdout.write("Sitio de captcha, usuarios de Mi cuenta y passkey de e2e listos\n");
  } finally {
    await app.close();
  }
}
main().then(
  () => process.exit(0),
  (e) => {
    process.stderr.write(`bootstrap fallo: ${e instanceof Error ? e.name : "error"}\n`);
    process.exit(1);
  },
);
