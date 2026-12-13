// Consulta, anclaje y verificación de la auditoría de datos (`data_audit_log`, escrita por el
// trigger `fn_guardian_data_audit`). Patrón: servicio de aplicación sobre un log append-only.
// Dos garantías de integridad, ambas recorridas por `verify()`:
//   1. cadena por registro (`change_signature`) y cadena global del log (`row_hash`), verificables
//      sin clave, recalculadas en SQL con la misma función que usa el trigger;
//   2. anclaje: `anchor()` escribe la cabeza (`seq` y `row_hash`) en la cadena `audit_event` del
//      ámbito global, sellada con HMAC de clave derivada de la master key (spec/AUDIT-CHAIN.md).
//      Un atacante con acceso de escritura a la base no puede rehacer el anclaje sin la clave.
import { Injectable, Logger } from "@nestjs/common";
import { GuardianError } from "@josepanz/guardian-core";
import { Prisma } from "@prisma/client";
import { ADVISORY_LOCKS } from "../../core/prisma/advisory-locks";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService, GLOBAL_AUDIT_SCOPE } from "../audit/audit.service";

export const ANCHOR_ACTION = "data_audit.anchor";
const ANCHOR_ACTOR = "system:data-audit-anchor";
const ANCHOR_PATTERN = /^data-audit:seq=([0-9]+):hash=([0-9a-f]{64})$/;
const MAX_ANCHORS_CHECKED = 1000;

export interface DataAuditEntryView {
  readonly seq: number;
  readonly at: string;
  readonly table: string;
  readonly recordId: string;
  readonly recordPublicId: string | null;
  readonly operation: "insert" | "update" | "delete";
  readonly version: number | null;
  readonly changedColumns: readonly string[];
  readonly oldData: unknown;
  readonly newData: unknown;
  readonly actor: string;
  readonly reason: string | null;
  readonly traceId: string | null;
  readonly ip: string | null;
  readonly userAgent: string | null;
}

export interface DataAuditPage {
  readonly items: readonly DataAuditEntryView[];
  /** `seq` a pasar como `before` para la página siguiente (más antigua); `null` si no hay más. */
  readonly nextBefore: number | null;
}

export interface DataAuditQuery {
  readonly table?: string | undefined;
  readonly recordId?: string | undefined;
  readonly actor?: string | undefined;
  readonly from?: Date | undefined;
  readonly to?: Date | undefined;
  readonly before?: number | undefined;
  readonly limit: number;
}

export type DataAuditVerifyResult =
  | {
      readonly ok: true;
      readonly auditEvents: number;
      readonly dataRows: number;
      readonly headSeq: number | null;
      readonly anchorsChecked: number;
    }
  | { readonly ok: false; readonly code: string; readonly seq?: number };

const OPERATIONS = { I: "insert", U: "update", D: "delete" } as const;

@Injectable()
export class DataAuditService {
  private readonly logger = new Logger(DataAuditService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  /** Entradas del tenant (más nuevas primero). El filtro de tenant lo fija el llamador. */
  async list(tenantId: string, q: DataAuditQuery): Promise<DataAuditPage> {
    const rows = await this.prisma.dataAuditLog.findMany({
      where: {
        tenantId,
        ...(q.table === undefined ? {} : { tableName: q.table }),
        ...(q.recordId === undefined
          ? {}
          : { OR: [{ recordId: q.recordId }, { recordPublicId: q.recordId }] }),
        ...(q.actor === undefined ? {} : { actor: q.actor }),
        ...(q.before === undefined ? {} : { seq: { lt: BigInt(q.before) } }),
        ...(q.from === undefined && q.to === undefined
          ? {}
          : {
              occurredAt: {
                ...(q.from === undefined ? {} : { gte: q.from }),
                ...(q.to === undefined ? {} : { lte: q.to }),
              },
            }),
      },
      orderBy: { seq: "desc" },
      take: q.limit + 1,
    });
    const items = rows.slice(0, q.limit);
    return {
      items: items.map((r) => ({
        seq: Number(r.seq),
        at: r.occurredAt.toISOString(),
        table: r.tableName,
        recordId: r.recordId,
        recordPublicId: r.recordPublicId,
        operation: OPERATIONS[r.operation as keyof typeof OPERATIONS],
        version: r.audVersion,
        changedColumns: r.changedColumns,
        oldData: r.oldData,
        newData: r.newData,
        actor: r.actor,
        reason: r.reason,
        traceId: r.traceId,
        ip: r.ip,
        userAgent: r.userAgent,
      })),
      nextBefore: rows.length > q.limit ? Number(items.at(-1)?.seq ?? 0) : null,
    };
  }

  /**
   * Ancla la cabeza del log en `audit_event`. Idempotente: si la cabeza ya está anclada no escribe.
   * Corre bajo advisory lock (un solo pod). Devuelve `true` si escribió un anclaje nuevo.
   */
  async anchor(): Promise<boolean> {
    const head = await this.prisma.$transaction(async (tx) => {
      const rows = await tx.$queryRaw<{ locked: boolean }[]>(
        Prisma.sql`SELECT pg_try_advisory_xact_lock(${ADVISORY_LOCKS.DATA_AUDIT_ANCHOR}::bigint) AS locked`,
      );
      if (rows[0]?.locked !== true) return null;
      const last = await tx.dataAuditLog.findFirst({
        orderBy: { seq: "desc" },
        select: { seq: true, rowHash: true },
      });
      if (last === null) return null;
      const prev = await tx.auditEvent.findFirst({
        where: { scope: GLOBAL_AUDIT_SCOPE, action: ANCHOR_ACTION },
        orderBy: { seq: "desc" },
        select: { resource: true },
      });
      const m = prev === null ? null : ANCHOR_PATTERN.exec(prev.resource);
      if (m !== null && BigInt(m[1] ?? "0") === last.seq) return null;
      return last;
    });
    if (head === null) return false;
    await this.audit.record({
      scope: GLOBAL_AUDIT_SCOPE,
      actor: ANCHOR_ACTOR,
      action: ANCHOR_ACTION,
      resource: `data-audit:seq=${head.seq.toString()}:hash=${head.rowHash}`,
      outcome: "success",
    });
    return true;
  }

  /** Recorre las dos cadenas y los anclajes; devuelve el primer fallo con un código estable. */
  async verify(): Promise<DataAuditVerifyResult> {
    let auditEvents: number;
    try {
      auditEvents = (await this.audit.verifyScope(GLOBAL_AUDIT_SCOPE)).length;
    } catch (e) {
      if (!(e instanceof GuardianError)) throw e;
      return { ok: false, code: `AUDIT_CHAIN_${e.code}` };
    }

    // Cadena global del log: cada fila recalcula su hash y apunta al hash de la fila anterior.
    const global = await this.prisma.$queryRaw<{ seq: bigint }[]>`
      SELECT x.seq FROM (
        SELECT seq, prev_row_hash, row_hash,
               lag(row_hash) OVER (ORDER BY seq) AS prev_in_log,
               fn_guardian_data_audit_row_hash(prev_row_hash, seq, table_name, record_id, operation,
                 change_signature, old_data, new_data) AS expected
        FROM data_audit_log) x
      WHERE x.row_hash <> x.expected OR (x.prev_in_log IS NOT NULL AND x.prev_row_hash <> x.prev_in_log)
      ORDER BY x.seq LIMIT 1`;
    if (global[0] !== undefined) {
      return { ok: false, code: "DATA_CHAIN_BROKEN", seq: Number(global[0].seq) };
    }

    // Cadena por registro: firma recalculable y enlazada con la versión anterior del mismo registro.
    const perRecord = await this.prisma.$queryRaw<{ seq: bigint }[]>`
      SELECT x.seq FROM (
        SELECT seq, record_id, prev_signature, change_signature, checksum, aud_version,
               lag(change_signature) OVER (PARTITION BY table_name, record_id ORDER BY seq) AS prev_in_log
        FROM data_audit_log WHERE change_signature IS NOT NULL) x
      WHERE x.change_signature <> encode(sha256(convert_to(
              coalesce(x.prev_signature, '') || '|' || x.record_id || '|' || x.checksum || '|' || x.aud_version::text,
              'UTF8')), 'hex')
         OR (x.prev_in_log IS NOT NULL AND x.prev_signature <> x.prev_in_log)
      ORDER BY x.seq LIMIT 1`;
    if (perRecord[0] !== undefined) {
      return { ok: false, code: "RECORD_CHAIN_BROKEN", seq: Number(perRecord[0].seq) };
    }

    const bounds = await this.prisma.$queryRaw<
      { min: bigint | null; max: bigint | null; n: bigint }[]
    >`
      SELECT min(seq) AS min, max(seq) AS max, count(*)::bigint AS n FROM data_audit_log`;
    const minSeq = bounds[0]?.min ?? null;
    const maxSeq = bounds[0]?.max ?? null;
    const dataRows = Number(bounds[0]?.n ?? 0n);

    // Anclajes (selladas con HMAC por la cadena audit_event): el log debe seguir produciendo el
    // mismo `row_hash` en ese `seq`; si la cola fue truncada, la cabeza anclada ya no existe.
    const anchors = await this.prisma.auditEvent.findMany({
      where: { scope: GLOBAL_AUDIT_SCOPE, action: ANCHOR_ACTION },
      orderBy: { seq: "desc" },
      take: MAX_ANCHORS_CHECKED,
      select: { resource: true },
    });
    let checked = 0;
    for (const a of anchors) {
      const m = ANCHOR_PATTERN.exec(a.resource);
      if (m === null) return { ok: false, code: "ANCHOR_MALFORMED" };
      const seq = BigInt(m[1] ?? "0");
      if (minSeq !== null && seq < minSeq) continue; // ya purgado por retención
      if (maxSeq === null || seq > maxSeq)
        return { ok: false, code: "ANCHOR_HEAD_MISSING", seq: Number(seq) };
      const row = await this.prisma.dataAuditLog.findFirst({
        where: { seq },
        select: { rowHash: true },
      });
      if (row?.rowHash !== m[2]) return { ok: false, code: "ANCHOR_MISMATCH", seq: Number(seq) };
      checked += 1;
    }
    this.logger.log(
      `Verificación de auditoría de datos: ${String(dataRows)} filas, ${String(checked)} anclajes`,
    );
    return {
      ok: true,
      auditEvents,
      dataRows,
      headSeq: maxSeq === null ? null : Number(maxSeq),
      anchorsChecked: checked,
    };
  }
}
