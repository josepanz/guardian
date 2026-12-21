// Tareas de arranque opt-in del despliegue en un solo servicio (oleada 18d): `MIGRATE_ON_START` corre
// `prisma migrate deploy` y `SEED_ON_START` el seed idempotente, ANTES de escuchar. Ambas apagadas por
// defecto. Con varias réplicas arrancando a la vez, todo corre dentro de UN advisory lock transaccional
// de PostgreSQL (`pg_advisory_xact_lock`): la segunda réplica espera, y al entrar encuentra el trabajo
// hecho (migrate deploy y el seed son idempotentes). El lock vive en una transacción interactiva, que
// es compatible con un pooler en modo transacción; `migrate deploy`, en cambio, necesita una conexión
// directa (`MIGRATE_DATABASE_URL`). Falla cerrado: cualquier error aborta el arranque (exit 1).
// En producción con varias réplicas sigue siendo mejor el Job de migración aparte.
// El proceso hijo de migración recibe SOLO la URL de base y lo necesario para la red (nunca las
// master keys); el del seed hereda el entorno porque necesita la master key.
import { spawn } from "node:child_process";
import { join } from "node:path";
import { PrismaClient } from "@prisma/client";
import type { AppConfig } from "../core/config";

/** Clave del advisory lock de arranque (constante arbitraria y propia de guardian). */
export const STARTUP_LOCK_KEY = 7_240_018_341;

export interface RunResult {
  readonly code: number | null;
  /** Salida combinada (stdout y stderr), acotada a las últimas líneas. */
  readonly output: string;
}

export interface StartupDeps {
  /** Ejecuta `fn` con el advisory lock tomado; el lock se libera al terminar (commit o rollback). */
  readonly withLock: <T>(url: string, timeoutMs: number, fn: () => Promise<T>) => Promise<T>;
  readonly run: (
    file: string,
    args: readonly string[],
    env: Readonly<Record<string, string | undefined>>,
    timeoutMs: number,
  ) => Promise<RunResult>;
  /** Ruta de la CLI de Prisma cuando la config no la fija (`undefined` si no está instalada). */
  readonly resolvePrismaCli: () => string | undefined;
}

export interface StartupLogger {
  log(message: string, context: string): void;
  warn(message: string, context: string): void;
}

export class StartupTaskError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StartupTaskError";
  }
}

const CONTEXT = "Startup";
const MAX_OUTPUT_LINES = 40;

async function withAdvisoryLock<T>(
  url: string,
  timeoutMs: number,
  fn: () => Promise<T>,
): Promise<T> {
  const client = new PrismaClient({ datasourceUrl: url, log: ["error"] });
  try {
    return await client.$transaction(
      async (tx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(${STARTUP_LOCK_KEY}::bigint)`;
        return fn();
      },
      { maxWait: 30_000, timeout: timeoutMs },
    );
  } finally {
    await client.$disconnect();
  }
}

function runChild(
  file: string,
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  timeoutMs: number,
): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(file, [...args], { env, stdio: ["ignore", "pipe", "pipe"] });
    const lines: string[] = [];
    const collect = (chunk: Buffer): void => {
      for (const line of chunk.toString("utf8").split(/\r?\n/)) {
        if (line.trim() !== "") lines.push(line);
        if (lines.length > MAX_OUTPUT_LINES) lines.shift();
      }
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("error", () => {
      clearTimeout(timer);
      resolve({ code: null, output: lines.join("\n") });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, output: lines.join("\n") });
    });
  });
}

function resolvePrismaCli(): string | undefined {
  try {
    return require.resolve("prisma/build/index.js");
  } catch {
    return undefined;
  }
}

export const DEFAULT_STARTUP_DEPS: StartupDeps = {
  withLock: withAdvisoryLock,
  run: runChild,
  resolvePrismaCli,
};

/** Variables que la CLI de Prisma necesita (red, certificados y sus propias PRISMA_*), sin secretos de guardian. */
export function migrateEnv(
  base: Readonly<Record<string, string | undefined>>,
  databaseUrl: string,
): Record<string, string | undefined> {
  const keep =
    /^(PATH|HOME|TMPDIR|LANG|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|(HTTPS?|NO|ALL)_PROXY|(https?|no|all)_proxy|PRISMA_.*)$/;
  const env: Record<string, string | undefined> = {};
  for (const [name, value] of Object.entries(base)) {
    if (keep.test(name)) env[name] = value;
  }
  env.GUARDIAN_DATABASE_URL = databaseUrl;
  return env;
}

function logOutput(logger: StartupLogger, label: string, output: string): void {
  for (const line of output.split("\n")) logger.log(`${label}: ${line}`, CONTEXT);
}

export async function runStartupTasks(
  config: AppConfig,
  logger: StartupLogger,
  baseEnv: Readonly<Record<string, string | undefined>>,
  deps: StartupDeps = DEFAULT_STARTUP_DEPS,
): Promise<void> {
  const { migrateOnStart, seedOnStart } = config.startup;
  if (!migrateOnStart && !seedOnStart) return;
  const timeoutMs = config.startup.migrateTimeoutSeconds * 1000;
  const url = config.startup.migrateDatabaseUrl ?? config.databaseUrl;

  let prismaCli: string | undefined;
  if (migrateOnStart) {
    prismaCli = config.startup.prismaCli ?? deps.resolvePrismaCli();
    if (prismaCli === undefined) {
      throw new StartupTaskError(
        "MIGRATE_ON_START=true requiere la CLI de Prisma en la imagen (MIGRATE_PRISMA_CLI)",
      );
    }
  }
  const schema = config.startup.schemaPath ?? join(process.cwd(), "prisma", "schema.prisma");

  await deps.withLock(url, timeoutMs, async () => {
    if (prismaCli !== undefined) {
      logger.log("migraciones: prisma migrate deploy (con advisory lock)", CONTEXT);
      const res = await deps.run(
        process.execPath,
        [prismaCli, "migrate", "deploy", "--schema", schema],
        migrateEnv(baseEnv, url),
        timeoutMs,
      );
      logOutput(logger, "migrate", res.output);
      if (res.code !== 0) {
        throw new StartupTaskError(`prisma migrate deploy falló (código ${String(res.code)})`);
      }
    }
    if (seedOnStart) {
      logger.log("seed idempotente (SEED_ON_START)", CONTEXT);
      const res = await deps.run(
        process.execPath,
        [join(__dirname, "..", "cli", "seed.js")],
        baseEnv,
        timeoutMs,
      );
      // La CLI del seed solo escribe estados y conteos (nunca contraseñas ni hashes).
      logOutput(logger, "seed", res.output);
      if (res.code !== 0) {
        throw new StartupTaskError(`el seed falló (código ${String(res.code)})`);
      }
    }
  });
}
