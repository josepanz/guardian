// Ejecuta la CLI de Prisma con una GUARDIAN_DATABASE_URL de PLACEHOLDER si el entorno no define una.
// Sirve a `prisma validate` y `prisma generate`, que solo necesitan una URL con forma válida y no
// se conectan a nada; así no hay un `.env` commiteado. Una GUARDIAN_DATABASE_URL real del entorno tiene
// precedencia. No usar para `migrate` ni `db seed`: esos exigen la URL real.
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";

const PLACEHOLDER = "postgresql://guardian:change-me@localhost:5432/guardian?schema=public";

const env = { ...process.env };
// Fallback legado: DATABASE_URL se acepta si GUARDIAN_DATABASE_URL no está definida.
if (env.GUARDIAN_DATABASE_URL === undefined || env.GUARDIAN_DATABASE_URL === "") {
  env.GUARDIAN_DATABASE_URL =
    env.DATABASE_URL !== undefined && env.DATABASE_URL !== "" ? env.DATABASE_URL : PLACEHOLDER;
}

const prismaCli = createRequire(import.meta.url).resolve("prisma/build/index.js");
const result = spawnSync(process.execPath, [prismaCli, ...process.argv.slice(2)], {
  stdio: "inherit",
  env,
});
process.exit(result.status ?? 1);
