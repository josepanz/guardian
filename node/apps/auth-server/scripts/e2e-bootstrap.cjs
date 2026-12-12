// Prepara datos para los e2e de navegador sobre la base ya migrada y sembrada: crea un sitio de captcha
// en el tenant demo (hosts permitidos: localhost, el origen de la pagina de prueba) y escribe su sitekey en node/e2e/.state.json.
// Usa el contexto de aplicacion de Nest compilado (dist), sin HTTP. No escribe secretos: el `secret` del
// sitio se descarta.
require("reflect-metadata");
const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { NestFactory } = require("@nestjs/core");
const { AppModule } = require("../dist/app.module");
const { PrismaService } = require("../dist/core/prisma/prisma.service");
const { CaptchaSiteService } = require("../dist/modules/captcha/captcha-site.service");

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
    const out = join(__dirname, "..", "..", "..", "e2e", ".state.json");
    writeFileSync(out, JSON.stringify({ siteKey: site.siteKey }));
    process.stdout.write("Sitio de captcha de e2e creado\n");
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
