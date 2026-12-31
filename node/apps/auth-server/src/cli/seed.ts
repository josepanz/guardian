#!/usr/bin/env node
// `guardian-seed`: crea el tenant de plataforma y el primer administrador. Es idempotente y está
// pensado para correr como Job (Kubernetes) o servicio one-shot (compose) con la imagen del server:
//   node dist/cli/seed.js [--file <seed.json>] [--confirm <slug>] [--secrets-out <archivo>] [--dry-run]
// Variables: GUARDIAN_DATABASE_URL, GUARDIAN_SEED_ADMIN_EMAIL, GUARDIAN_SEED_ADMIN_PASSWORD (o
// GUARDIAN_SEED_ADMIN_PASSWORD_FILE, preferible), GUARDIAN_SEED_TENANT_SLUG ("platform"),
// GUARDIAN_SEED_TENANT_NAME ("Platform"), GUARDIAN_SEED_ADMIN_NAME ("Admin"), GUARDIAN_SEED_FILE y,
// en producción, GUARDIAN_SEED_CONFIRM = el slug del tenant. Sin contraseña por defecto.
// GUARDIAN_SEED_TX_TIMEOUT_MS (10000) y GUARDIAN_SEED_TX_MAX_WAIT_MS (5000) amplían la transacción
// del seed contra una base lejana (P2028); no cambian los plazos del servidor.
// `captchaSites` del seed.json: sitios de captcha declarativos; las secretas de los NUEVOS van al
// archivo GUARDIAN_SEED_SECRETS_OUT (0600), nunca a la salida.
// `federationSources`: fuentes de login con Google/Apple; el secreto sale de una variable o archivo
// (`secretEnv` / `secretFile`), nunca del seed.json.
// `oauthClients`: clientes OAuth de ejemplo (web, spa, native, m2m); el secreto de web y m2m sale de una
// variable o archivo (`secretEnv` / `secretFile`), nunca del seed.json.
// Códigos de salida: 0 ok, 1 error de ejecución, 2 uso o configuración inválida.
// Solo escribe estados y conteos: nunca contraseñas, hashes ni valores de variables.
import "reflect-metadata";
import { clientSecretHash } from "@josepanz/guardian-core";
import { loadAppConfig, readProcessEnv } from "../core/config";
import { PrismaService } from "../core/prisma/prisma.service";
import { ClockService } from "../core/crypto/clock.service";
import { KeyRingService } from "../core/crypto/key-ring.service";
import { AuditService } from "../modules/audit/audit.service";
import { CaptchaKeysService } from "../modules/captcha/captcha-keys.service";
import { SourceSecretService } from "../modules/identity/source-secret.service";
import { fileSecretsSink, SeedCaptchaConfigError } from "./seed-captcha";
import { previewCaptchaSites, runSeed, SEED_ACTOR, type CaptchaSeedDeps } from "./seed-run";
import { parseSeedArgs, resolveSeedPlan, SeedConfigError } from "./seed-settings";

const out = (o: object): void => {
  process.stdout.write(`${JSON.stringify(o)}\n`);
};

async function main(): Promise<number> {
  const args = parseSeedArgs(process.argv.slice(2));
  if (args === undefined) {
    process.stderr.write(
      "Uso: guardian-seed [--file <seed.json>] [--confirm <slug>] [--secrets-out <archivo>] [--dry-run]\n",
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
  const hasSites = plan.captchaSites.length > 0;
  const hasFederation = plan.federationSources.length > 0;
  const hasClientSecrets = plan.oauthClients.some((c) => c.secret !== undefined);
  if (args.dryRun && !hasSites) {
    out({
      level: "info",
      msg: "Seed (dry-run): no se escribió nada",
      tenant: plan.tenant.slug,
      admin: plan.admin.email.replace(/^(.).*(@.*)$/, "$1***$2"),
      production: plan.production,
      ...(hasFederation
        ? {
            federationSources: plan.federationSources.map((f) => ({
              name: f.name,
              secretAvailable: f.secret !== undefined,
            })),
          }
        : {}),
      ...(plan.oauthClients.length > 0
        ? {
            oauthClients: plan.oauthClients.map((c) => ({
              clientId: c.clientId,
              kind: c.kind,
              secretAvailable: c.secret !== undefined,
            })),
          }
        : {}),
    });
    return 0;
  }
  const config = loadAppConfig();
  const prisma = new PrismaService(config);
  // La master key solo se carga si hay sitios, fuentes federadas o secretos de cliente: los sellan con ella.
  const keyRing =
    hasSites || hasFederation || hasClientSecrets ? new KeyRingService(config, prisma) : undefined;
  try {
    let captcha: CaptchaSeedDeps | undefined;
    if (keyRing !== undefined) await keyRing.onModuleInit();
    if (keyRing !== undefined && hasSites) {
      const audit = new AuditService(prisma, keyRing, new ClockService());
      captcha = {
        keys: new CaptchaKeysService(keyRing),
        sink: plan.secretsOut === undefined ? undefined : fileSecretsSink(plan.secretsOut),
        onCommitted: async (events) => {
          for (const e of events) {
            await audit.recordSafe({
              scope: `tenant:${e.tenantPublicId}`,
              tenantId: e.tenantId,
              actor: SEED_ACTOR,
              action: `admin.captcha-sites.${e.action}`,
              resource: `captcha-site:${e.sitePublicId}`,
              outcome: "success",
            });
          }
        },
      };
    }
    if (args.dryRun && captcha !== undefined) {
      const captchaSites = await previewCaptchaSites(prisma, plan, captcha);
      out({ level: "info", msg: "Seed (dry-run): no se escribió nada", captchaSites });
      return 0;
    }
    const sourceSecrets = keyRing === undefined ? undefined : new SourceSecretService(keyRing);
    const report = await runSeed(
      prisma,
      plan,
      env,
      captcha,
      sourceSecrets === undefined
        ? undefined
        : { seal: (id: string, secret: string) => sourceSecrets.seal(id, secret) },
      keyRing === undefined
        ? undefined
        : {
            hashSecret: (secret: string) => {
              const version = keyRing.ring.activeVersion();
              return { hash: clientSecretHash(keyRing.ring, version, secret, "issue"), version };
            },
          },
    );
    out({ level: "info", msg: "Seed aplicado", ...report });
    return 0;
  } finally {
    keyRing?.onModuleDestroy();
    await prisma.$disconnect();
  }
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    if (error instanceof SeedCaptchaConfigError) {
      out({ level: "error", msg: "Sitios de captcha inválidos", problems: error.problems });
      process.exit(2);
    }
    const name = error instanceof Error ? error.name : "Error";
    const code =
      typeof error === "object" && error !== null && "code" in error ? String(error.code) : "";
    process.stderr.write(
      `${JSON.stringify({ level: "error", msg: "Fallo del seed", error: name, code })}\n`,
    );
    process.exit(1);
  },
);
