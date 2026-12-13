#!/usr/bin/env node
// Migración de las ROOT de `env`/`file` a la base (provider `db`), ver `master-key-import.ts`.
//   node dist/cli/master-key-import.js [--dry-run]
// Requisitos: el entorno ACTUAL (MASTER_KEY_PROVIDER=env|file con sus ROOT) más la KEK
// (GUARDIAN_KEK_FILES o GUARDIAN_KEK_V<n>) y GUARDIAN_DATABASE_URL. Solo escribe versiones, estados
// y KCV: nunca material de clave.
import "reflect-metadata";
import { loadAppConfig } from "../core/config";
import { KekSet } from "../core/crypto/kek";
import { PrismaService } from "../core/prisma/prisma.service";
import { importRoots, loadSourceRoots } from "../modules/master-keys/master-key-import";

async function main(): Promise<number> {
  const rest = process.argv.slice(2);
  if (rest.some((a) => a !== "--dry-run")) {
    process.stderr.write("Uso: guardian-master-key-import [--dry-run]\n");
    return 2;
  }
  const config = loadAppConfig();
  const materials = await loadSourceRoots(config);
  const keks = await KekSet.load(config.masterKey.kek);
  const prisma = new PrismaService(config);
  try {
    const report = await importRoots(prisma, keks, materials, { dryRun: rest.length > 0 });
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
      `${JSON.stringify({ level: "error", msg: "Fallo de la importación de master key", error: name, code })}\n`,
    );
    process.exit(1);
  },
);
