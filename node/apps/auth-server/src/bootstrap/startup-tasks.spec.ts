import { parseEnv } from "../core/config";
import {
  migrateEnv,
  runStartupTasks,
  StartupTaskError,
  type RunResult,
  type StartupDeps,
} from "./startup-tasks";

const BASE = {
  NODE_ENV: "test",
  GUARDIAN_DATABASE_URL: "postgresql://app:secret@pooler.example.com:6543/db?pgbouncer=true",
  GUARDIAN_ROOT_V1: "11".repeat(32),
};

function fakes(results: RunResult[] = []): {
  deps: StartupDeps;
  calls: {
    file: string;
    args: readonly string[];
    env: Readonly<Record<string, string | undefined>>;
  }[];
  locks: string[];
  events: string[];
} {
  const calls: {
    file: string;
    args: readonly string[];
    env: Readonly<Record<string, string | undefined>>;
  }[] = [];
  const locks: string[] = [];
  const events: string[] = [];
  const queue = [...results];
  const deps: StartupDeps = {
    withLock: async (url, _timeout, fn) => {
      locks.push(url);
      events.push("lock");
      try {
        return await fn();
      } finally {
        events.push("unlock");
      }
    },
    run: (file, args, env) => {
      calls.push({ file, args, env });
      events.push(`run:${String(args[1] ?? args[0])}`);
      return Promise.resolve(queue.shift() ?? { code: 0, output: "ok" });
    },
    resolvePrismaCli: () => "/opt/prisma/build/index.js",
  };
  return { deps, calls, locks, events };
}

const logger = (): {
  log: string[];
  l: { log: (m: string) => void; warn: (m: string) => void };
} => {
  const log: string[] = [];
  return { log, l: { log: (m) => void log.push(m), warn: (m) => void log.push(m) } };
};

describe("runStartupTasks", () => {
  it("apagado por defecto: no toma lock ni ejecuta nada", async () => {
    const f = fakes();
    await runStartupTasks(parseEnv(BASE), logger().l, {}, f.deps);
    expect(f.locks).toEqual([]);
    expect(f.calls).toEqual([]);
  });

  it("MIGRATE_ON_START: toma el lock, corre migrate deploy con el esquema y suelta el lock", async () => {
    const f = fakes([{ code: 0, output: "No pending migrations to apply." }]);
    const { log, l } = logger();
    await runStartupTasks(
      parseEnv({
        ...BASE,
        MIGRATE_ON_START: "true",
        MIGRATE_SCHEMA_PATH: "/opt/migrate/prisma/schema.prisma",
      }),
      l,
      {},
      f.deps,
    );
    expect(f.events).toEqual(["lock", "run:migrate", "unlock"]);
    expect(f.calls[0]?.args).toEqual([
      "/opt/prisma/build/index.js",
      "migrate",
      "deploy",
      "--schema",
      "/opt/migrate/prisma/schema.prisma",
    ]);
    expect(log.join("\n")).toContain("No pending migrations to apply.");
  });

  it("MIGRATE_DATABASE_URL (conexión directa) gana sobre la URL de la app para el lock y la CLI", async () => {
    const f = fakes();
    await runStartupTasks(
      parseEnv({
        ...BASE,
        MIGRATE_ON_START: "true",
        MIGRATE_DATABASE_URL: "postgresql://app:secret@direct.example.com:5432/db",
      }),
      logger().l,
      {},
      f.deps,
    );
    expect(f.locks).toEqual(["postgresql://app:secret@direct.example.com:5432/db"]);
    expect(f.calls[0]?.env.GUARDIAN_DATABASE_URL).toBe(
      "postgresql://app:secret@direct.example.com:5432/db",
    );
  });

  it("falla cerrado si migrate deploy sale con error: el arranque se aborta y el lock se libera", async () => {
    const f = fakes([{ code: 1, output: "P3009 migrate found failed migrations" }]);
    await expect(
      runStartupTasks(parseEnv({ ...BASE, MIGRATE_ON_START: "true" }), logger().l, {}, f.deps),
    ).rejects.toThrow(StartupTaskError);
    expect(f.events.at(-1)).toBe("unlock");
  });

  it("sin CLI de Prisma instalada falla con un mensaje claro y sin tomar el lock", async () => {
    const f = fakes();
    const deps: StartupDeps = { ...f.deps, resolvePrismaCli: () => undefined };
    await expect(
      runStartupTasks(parseEnv({ ...BASE, MIGRATE_ON_START: "true" }), logger().l, {}, deps),
    ).rejects.toThrow(/MIGRATE_PRISMA_CLI/);
    expect(f.locks).toEqual([]);
  });

  it("SEED_ON_START corre el seed DESPUÉS de migrar y dentro del mismo lock; el seed hereda el entorno", async () => {
    const f = fakes();
    await runStartupTasks(
      parseEnv({ ...BASE, MIGRATE_ON_START: "true", SEED_ON_START: "true" }),
      logger().l,
      { GUARDIAN_SEED_FILE: "/seed.json" },
      f.deps,
    );
    expect([f.events[0], f.events[1], f.events[3]]).toEqual(["lock", "run:migrate", "unlock"]);
    expect(f.calls).toHaveLength(2);
    expect(String(f.calls[1]?.args[0])).toMatch(/cli[\\/]seed\.js$/);
    expect(f.calls[1]?.env.GUARDIAN_SEED_FILE).toBe("/seed.json");
  });

  it("un seed fallido aborta el arranque", async () => {
    const f = fakes([{ code: 2, output: "config inválida" }]);
    await expect(
      runStartupTasks(parseEnv({ ...BASE, SEED_ON_START: "true" }), logger().l, {}, f.deps),
    ).rejects.toThrow(/seed/);
  });
});

describe("migrateEnv", () => {
  it("pasa a la CLI solo red, certificados, PRISMA_* y la URL: nunca las master keys", () => {
    const env = migrateEnv(
      {
        PATH: "/usr/bin",
        HOME: "/home/node",
        HTTPS_PROXY: "http://proxy.example.com:3128",
        PRISMA_ENGINES_MIRROR: "https://mirror.example.com",
        GUARDIAN_ROOT_V1: "11".repeat(32),
        GUARDIAN_DATABASE_URL: "postgresql://old",
        SENDGRID_API_KEY: "x",
      },
      "postgresql://new",
    );
    expect(Object.keys(env).sort()).toEqual(
      ["GUARDIAN_DATABASE_URL", "HOME", "HTTPS_PROXY", "PATH", "PRISMA_ENGINES_MIRROR"].sort(),
    );
    expect(env.GUARDIAN_DATABASE_URL).toBe("postgresql://new");
  });
});
