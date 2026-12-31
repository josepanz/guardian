// Contexto de auditoría de datos por transacción. Patrón: ambient context (AsyncLocalStorage) +
// decorator sobre las mutaciones — quien cambia (actor, motivo, trace, IP, user agent) viaja a los
// triggers `fn_guardian_data_audit` con `set_config(..., true)`, que vale solo dentro de la
// transacción. Sin contexto, el trigger registra `system:<application_name>`.
import { AsyncLocalStorage } from "node:async_hooks";
import type { Prisma, PrismaClient } from "@prisma/client";

export interface AuditContext {
  /** Identidad que cambia, p. ej. `user:<publicId>`. */
  readonly actor: string;
  readonly reason?: string | undefined;
  readonly traceId?: string | undefined;
  readonly ip?: string | undefined;
  readonly userAgent?: string | undefined;
}

/** Plazos de una transacción interactiva; lo ausente toma el default del cliente. */
export interface TransactionOptions {
  readonly timeout?: number;
  readonly maxWait?: number;
}

/** Cliente (o transacción) capaz de ejecutar SQL crudo. */
export type RawClient = Pick<PrismaClient, "$queryRaw">;

const storage = new AsyncLocalStorage<AuditContext>();

export const REASON_MAX = 200;
export const ACTOR_MAX = 200;
const UA_MAX = 256;

/** Texto seguro para el log: sin caracteres de control y acotado. */
function clean(value: string | undefined, max: number): string {
  if (value === undefined) return "";
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, max);
}

export function runWithAuditContext<T>(ctx: AuditContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function currentAuditContext(): AuditContext | undefined {
  return storage.getStore();
}

/** Fija el contexto en la transacción abierta `tx` (los valores vacíos limpian el ajuste). */
export async function applyAuditContext(tx: RawClient, ctx: AuditContext): Promise<void> {
  await tx.$queryRaw`SELECT
    set_config('guardian.actor', ${clean(ctx.actor, ACTOR_MAX)}, true),
    set_config('guardian.reason', ${clean(ctx.reason, REASON_MAX)}, true),
    set_config('guardian.trace_id', ${clean(ctx.traceId, 64)}, true),
    set_config('guardian.ip', ${clean(ctx.ip, 64)}, true),
    set_config('guardian.user_agent', ${clean(ctx.userAgent, UA_MAX)}, true)`;
}

/**
 * `withAuditContext(client, ctx, fn)`: abre una transacción, fija el contexto y ejecuta `fn`.
 * Es la forma explícita (jobs, CLI); las rutas de administración lo reciben del interceptor.
 */
export function withAuditContext<T>(
  client: Pick<PrismaClient, "$transaction">,
  ctx: AuditContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
  options?: TransactionOptions,
): Promise<T> {
  return runWithAuditContext(ctx, () =>
    client.$transaction(async (tx) => {
      await applyAuditContext(tx, ctx);
      return fn(tx);
    }, options),
  );
}
