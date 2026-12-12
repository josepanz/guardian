// App Nest completa para e2e SIN base ni Redis: se reemplazan los providers de Prisma (FakePrisma),
// Redis (sin cliente: memoria por pod), reloj y configuración. Es la misma `configureApp` que usa
// `main.ts`, así que los headers, CORS, pipes y filtros son los reales.
import type { INestApplication, Type } from "@nestjs/common";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { Test } from "@nestjs/testing";
import { AppModule } from "../../src/app.module";
import { configureApp } from "../../src/bootstrap/configure-app";
import { APP_CONFIG, type AppConfig } from "../../src/core/config";
import { ClockService } from "../../src/core/crypto/clock.service";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { RedisService } from "../../src/core/redis/redis.service";
import { FakePrisma, setFakeNow } from "./fake-prisma";
import { FakeClock } from "./harness";
import { testConfig } from "./test-env";

export interface TestApp {
  readonly app: NestExpressApplication & INestApplication;
  readonly prisma: FakePrisma;
  readonly clock: FakeClock;
  readonly config: AppConfig;
}

export async function createTestApp(
  overrides: Record<string, string> = {},
  extraControllers: Type<unknown>[] = [],
): Promise<TestApp> {
  const config = testConfig(overrides);
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  setFakeNow(() => clock.nowDate());
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule],
    controllers: extraControllers,
  })
    .overrideProvider(APP_CONFIG)
    .useValue(config)
    .overrideProvider(PrismaService)
    .useValue(prisma)
    .overrideProvider(RedisService)
    .useValue({ client: undefined, shared: false, ping: () => Promise.resolve(true) })
    .overrideProvider(ClockService)
    .useValue(clock)
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>(
    // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment -- opciones de Nest: clase de datos sin métodos, no exportada
    { bodyParser: false },
  );
  configureApp(app, config);
  await app.init();
  return { app, prisma, clock, config };
}
