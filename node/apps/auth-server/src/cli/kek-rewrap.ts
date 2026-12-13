#!/usr/bin/env node
// `guardian-kek-rewrap`: rotación de la KEK del provider `db` (ver `modules/master-keys/kek-rewrap.ts`).
//   node dist/cli/kek-rewrap.js [--to-kek <n>] [--dry-run]
// Requisitos: la KEK vieja y la nueva montadas (GUARDIAN_KEK_FILES o GUARDIAN_KEK_V<n>) y
// GUARDIAN_DATABASE_URL. Re-cifra todas las ROOT en una transacción. Solo escribe versiones y
// conteos: nunca material de clave.
import "reflect-metadata";
import { loadAppConfig } from "../core/config";
import { KekSet } from "../core/crypto/kek";
import { PrismaService } from "../core/prisma/prisma.service";
import { rewrapKek } from "../modules/master-keys/kek-rewrap";

function parseArgs(argv: readonly string[]): { toKek?: number; dryRun: boolean } | undefined {
  let toKek: number | undefined;
  let dryRun = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dry-run") dryRun = true;
    else if (arg === "--to-kek") {
      toKek = Number(argv[++i]);
      if (!Number.isInteger(toKek) || toKek < 1) return undefined;
    } else return undefined;
  }
  return { ...(toKek === undefined ? {} : { toKek }), dryRun };
}

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  if (args === undefined) {
    process.stderr.write("Uso: guardian-kek-rewrap [--to-kek <versión>] [--dry-run]\n");
    return 2;
  }
  const config = loadAppConfig();
  const keks = await KekSet.load(config.masterKey.kek);
  const prisma = new PrismaService(config);
  try {
    const report = await rewrapKek(prisma, keks, args);
    process.stdout.write(`${JSON.stringify(report)}\n`);
    return 0;
  } finally {
    keks.destroy();
    await prisma.$disconnect();
  }
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    const name = error instanceof Error ? error.name : "Error";
    const code =
      typeof error === "object" && error !== null && "code" in error ? String(error.code) : "";
    process.stderr.write(
      `${JSON.stringify({ level: "error", msg: "Fallo del rewrap de KEK", error: name, code })}\n`,
    );
    process.exit(1);
  },
);
