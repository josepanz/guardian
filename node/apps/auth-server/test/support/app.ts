// App Nest completa para e2e SIN base ni Redis: se reemplazan los providers de Prisma (FakePrisma),
// Redis (sin cliente: memoria por pod), reloj y configuración. Es la misma `configureApp` que usa
// `main.ts`, así que los headers, CORS, pipes y filtros son los reales.
import type { INestApplication, Type } from "@nestjs/common";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { Test } from "@nestjs/testing";
import { AppModule } from "../../src/app.module";
import { DetachedTasks, InlineTasks } from "../../src/common/detached-tasks";
import { configureApp } from "../../src/bootstrap/configure-app";
import { APP_CONFIG, type AppConfig } from "../../src/core/config";
import { ClockService } from "../../src/core/crypto/clock.service";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { RedisService } from "../../src/core/redis/redis.service";
import { FakePrisma, setFakeNow } from "./fake-prisma";
import { FakeClock } from "./harness";
import { testConfig } from "./test-env";

/**
 * Modo integración (`E2E_REAL_DB=1`): los mismos e2e corren contra PostgreSQL y Redis REALES
 * (`TEST_DATABASE_URL`, `TEST_REDIS_URL`; migraciones ya aplicadas). La app usa su PrismaService y su
 * RedisService reales; `TestApp.prisma` apunta al cliente real (misma API que el fake en lo que usan
 * los fixtures). Las tablas se vacían antes de armar cada app, así que cada spec parte de cero.
 */
export const REAL_DB = process.env.E2E_REAL_DB === "1";

/** Esquema de la URL (`?schema=`), `public` si no lo trae: igual que Prisma. */
export function schemaOf(url: string): string {
  return new URL(url).searchParams.get("schema") ?? "public";
}

async function truncateAll(url: string): Promise<void> {
  const schema = schemaOf(url);
  const { PrismaClient } = await import("@prisma/client");
  const client = new PrismaClient({ datasources: { db: { url } } });
  try {
    const rows = await client.$queryRaw<{ tablename: string }[]>`
      SELECT tablename FROM pg_tables WHERE schemaname = ${schema} AND tablename <> '_prisma_migrations'`;
    if (rows.length > 0) {
      const list = rows.map((r) => `"${schema.replaceAll('"', '""')}"."${r.tablename}"`).join(", ");
      // audit_event es append-only (trigger): se desactivan los triggers de usuario solo en esta
      // transacción (requiere superusuario, que es el usuario del service de CI).
      await client.$transaction([
        client.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
        client.$executeRawUnsafe(`TRUNCATE TABLE ${list} RESTART IDENTITY CASCADE`),
      ]);
    }
  } finally {
    await client.$disconnect();
  }
}

export interface TestApp {
  readonly app: NestExpressApplication & INestApplication;
  readonly prisma: FakePrisma;
  readonly clock: FakeClock;
  readonly config: AppConfig;
}

export async function createTestApp(
  overrides: Record<string, string> = {},
  extraControllers: Type<unknown>[] = [],
  /** `reset: false` conserva la base (segunda réplica sobre los mismos datos, solo en modo real). */
  opts: { readonly reset?: boolean; readonly realDetachedTasks?: boolean } = {},
): Promise<TestApp> {
  const dbUrl = process.env.TEST_DATABASE_URL;
  const redisUrl = process.env.TEST_REDIS_URL;
  if (REAL_DB && dbUrl === undefined) throw new Error("E2E_REAL_DB=1 requiere TEST_DATABASE_URL");
  const config = testConfig({
    ...(REAL_DB
      ? {
          GUARDIAN_DATABASE_URL: dbUrl ?? "",
          ...(redisUrl === undefined ? {} : { GUARDIAN_REDIS_URL: redisUrl }),
        }
      : {}),
    ...overrides,
  });
  const fake = new FakePrisma();
  const clock = new FakeClock(REAL_DB ? Date.now() : undefined);
  if (REAL_DB && opts.reset !== false) await truncateAll(dbUrl ?? "");
  else setFakeNow(() => clock.nowDate());
  let builder = Test.createTestingModule({
    imports: [AppModule],
    controllers: extraControllers,
  })
    .overrideProvider(APP_CONFIG)
    .useValue(config)
    .overrideProvider(ClockService)
    .useValue(clock);
  // Las tareas en segundo plano (anti-enumeración por tiempo) corren DENTRO de la petición para que los
  // e2e vean el estado al recibir la respuesta; `realDetachedTasks` deja el ejecutor real.
  if (opts.realDetachedTasks !== true)
    builder = builder.overrideProvider(DetachedTasks).useValue(new InlineTasks());
  if (!REAL_DB) {
    builder = builder
      .overrideProvider(PrismaService)
      .useValue(fake)
      .overrideProvider(RedisService)
      .useValue({ client: undefined, shared: false, ping: () => Promise.resolve(true) });
  }
  const moduleRef = await builder.compile();
  const prisma = REAL_DB ? (moduleRef.get<unknown>(PrismaService) as FakePrisma) : fake;
  const app = moduleRef.createNestApplication<NestExpressApplication>(
    // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment -- opciones de Nest: clase de datos sin métodos, no exportada
    { bodyParser: false },
  );
  configureApp(app, config);
  await app.init();
  return { app, prisma, clock, config };
}
