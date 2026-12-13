#!/usr/bin/env node
// `guardian-seed`: crea el tenant de plataforma y el primer administrador. Es idempotente y está
// pensado para correr como Job (Kubernetes) o servicio one-shot (compose) con la imagen del server:
//   node dist/cli/seed.js [--file <seed.json>] [--confirm <slug>] [--dry-run]
// Variables: GUARDIAN_DATABASE_URL, GUARDIAN_SEED_ADMIN_EMAIL, GUARDIAN_SEED_ADMIN_PASSWORD (o
// GUARDIAN_SEED_ADMIN_PASSWORD_FILE, preferible), GUARDIAN_SEED_TENANT_SLUG ("platform"),
// GUARDIAN_SEED_TENANT_NAME ("Platform"), GUARDIAN_SEED_ADMIN_NAME ("Admin"), GUARDIAN_SEED_FILE y,
// en producción, GUARDIAN_SEED_CONFIRM = el slug del tenant. Sin contraseña por defecto.
// Códigos de salida: 0 ok, 1 error de ejecución, 2 uso o configuración inválida.
// Solo escribe estados y conteos: nunca contraseñas, hashes ni valores de variables.
import "reflect-metadata";
import { loadAppConfig, readProcessEnv } from "../core/config";
import { PrismaService } from "../core/prisma/prisma.service";
import { runSeed, SeedConflictError } from "./seed-run";
import { parseSeedArgs, resolveSeedPlan, SeedConfigError } from "./seed-settings";

const out = (o: object): void => {
  process.stdout.write(`${JSON.stringify(o)}\n`);
};

async function main(): Promise<number> {
  const args = parseSeedArgs(process.argv.slice(2));
  if (args === undefined) {
    process.stderr.write(
      "Uso: guardian-seed [--file <seed.json>] [--confirm <slug>] [--dry-run]\n",
    );
    return 2;
  }
  const env = readProcessEnv();
  let plan;
  try {
    plan = resolveSeedPlan(env, args);
  } catch (e) {
    if (e instanceof SeedConfigError) {
      out({ level: "error", msg: "Configuración del seed inválida", problems: e.problems });
      return 2;
    }
    throw e;
  }
  if (args.dryRun) {
    out({
      level: "info",
      msg: "Seed (dry-run): no se escribió nada",
      tenant: plan.tenant.slug,
      admin: plan.admin.email.replace(/^(.).*(@.*)$/, "$1***$2"),
      production: plan.production,
    });
    return 0;
  }
  const config = loadAppConfig();
  const prisma = new PrismaService(config);
  try {
    const report = await runSeed(prisma, plan, env);
    out({ level: "info", msg: "Seed aplicado", ...report });
    return 0;
  } finally {
    await prisma.$disconnect();
  }
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    const name = error instanceof Error ? error.name : "Error";
    const code = error instanceof SeedConflictError ? error.code : "";
    process.stderr.write(
      `${JSON.stringify({ level: "error", msg: "Fallo del seed", error: name, code })}\n`,
    );
    process.exit(1);
  },
);
