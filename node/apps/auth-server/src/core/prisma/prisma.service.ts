// Cliente de Prisma como provider de Nest. Patrón: adapter con ciclo de vida + proxy decorador —
// conecta al arrancar y cierra al apagar. Las capas de módulos dependen de esta clase, no de
// `new PrismaClient`, para poder reemplazarla en tests (e2e sin base).
// Auditoría de datos: si hay un contexto ambiente (`runWithAuditContext`, lo fija el interceptor de
// las rutas de administración), toda escritura lo lleva a los triggers de la base: dentro de una
// transacción interactiva se fija al abrirla y fuera de ella cada escritura se envuelve en una.
import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import { PrismaClient, type Prisma } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../config";
import { applyAuditContext, currentAuditContext } from "./audit-context";

const WRITE_OPERATIONS: ReadonlySet<string> = new Set([
  "create",
  "createMany",
  "createManyAndReturn",
  "update",
  "updateMany",
  "updateManyAndReturn",
  "upsert",
  "delete",
  "deleteMany",
]);

const LIFECYCLE: ReadonlySet<string | symbol> = new Set(["onModuleInit", "onModuleDestroy"]);

/** Agrega `application_name` (lo lee el trigger para el actor `system:<app>`) si la URL no lo trae. */
export function withApplicationName(url: string, name = "guardian-auth-server"): string {
  try {
    const parsed = new URL(url);
    if (!parsed.searchParams.has("application_name")) {
      parsed.searchParams.set("application_name", name);
    }
    return parsed.toString();
  } catch {
    return url;
  }
}

const lowerFirst = (s: string): string => s.charAt(0).toLowerCase() + s.slice(1);

type Callable = (...args: unknown[]) => unknown;

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  constructor(@Inject(APP_CONFIG) config: AppConfig) {
    super({
      datasourceUrl: withApplicationName(config.databaseUrl),
      log: ["warn", "error"],
      // Bajo carga los valores de fábrica (2 s para obtener conexión, 5 s de vida) cortaban
      // transacciones cortas con P2028; si igual ocurre, el filtro de errores responde 503 reintentable.
      transactionOptions: { maxWait: 5_000, timeout: 10_000 },
    });
    // eslint-disable-next-line @typescript-eslint/no-this-alias -- el cliente base se usa dentro de la extensión
    const base: PrismaClient = this;
    const extended = this.$extends({
      query: {
        $allModels: {
          $allOperations: async (params) => {
            const { model, operation, args, query } = params;
            const ctx = currentAuditContext();
            const internal: unknown = Reflect.get(params, "__internalParams");
            const inTx =
              (internal as { transaction?: unknown } | undefined)?.transaction !== undefined;
            if (ctx === undefined || inTx || !WRITE_OPERATIONS.has(operation)) {
              return query(args);
            }
            // Escritura suelta con contexto: se envuelve en una transacción corta que lo fija.
            return base.$transaction(async (tx) => {
              await applyAuditContext(tx, ctx);
              const delegate: unknown = Reflect.get(tx, lowerFirst(model));
              const run: unknown = Reflect.get(delegate as object, operation);
              return (run as Callable).call(delegate, args);
            });
          },
        },
      },
    });
    const bound = new Map<string | symbol, unknown>();
    // Todo (modelos, $queryRaw, $connect...) sale del cliente extendido; solo el ciclo de vida de
    // Nest y `$transaction` (que fija el contexto al abrir) se resuelven aparte.
    return new Proxy(this, {
      get: (target, prop, receiver): unknown => {
        if (LIFECYCLE.has(prop)) return Reflect.get(target, prop, receiver);
        if (prop === "$transaction") {
          return (arg: unknown, ...rest: unknown[]): unknown => {
            const run = Reflect.get(extended, "$transaction") as Callable;
            if (typeof arg !== "function") return run.call(extended, arg, ...rest);
            const callback = arg as (tx: Prisma.TransactionClient) => Promise<unknown>;
            return run.call(
              extended,
              async (tx: Prisma.TransactionClient) => {
                const ctx = currentAuditContext();
                if (ctx !== undefined) await applyAuditContext(tx, ctx);
                return callback(tx);
              },
              ...rest,
            );
          };
        }
        const value: unknown = Reflect.get(extended, prop);
        if (typeof value !== "function") return value;
        let fn = bound.get(prop);
        if (fn === undefined) {
          fn = (value as Callable).bind(extended);
          bound.set(prop, fn);
        }
        return fn;
      },
    });
  }

  async onModuleInit(): Promise<void> {
    await this.$connect();
  }

  async onModuleDestroy(): Promise<void> {
    await this.$disconnect();
  }
}
