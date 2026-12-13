// Operación de la plataforma y auditoría para la consola. Patrón: servicio de lectura — nunca
// devuelve material de clave ni credenciales: master keys (versión, estado, KCV), proveedores de
// notificación (nombre y estado del circuito), ledger de envíos (destinatario ya enmascarado) y
// eventos de la cadena de auditoría del tenant con su verificación.
import { Injectable } from "@nestjs/common";
import { GuardianError } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  type AuditDetail,
  deriveDetail,
  describeAuditEvent,
  isAuditCode,
  resolveAuditCode,
  resolveLocale,
  validateDetail,
} from "../audit/audit-codes";
import { AuditService } from "../audit/audit.service";
import { NotificationService } from "../notifications/notification.service";
import { pageLimit } from "./admin-support";

export interface MasterKeyView {
  readonly version: number;
  readonly state: string;
  /** Valor de control (6 hex): permite verificar la ROOT sin exponerla. */
  readonly kcv: string;
  readonly provider: string;
  readonly activatedAt: string | null;
  readonly retiredAt: string | null;
}

/** Cambio de datos (de `data_audit_log`) hecho en la misma request que el evento (mismo trace id). */
export interface DataChangeView {
  readonly seq: number;
  readonly table: string;
  readonly recordId: string | null;
  readonly operation: "insert" | "update" | "delete";
  readonly version: number | null;
  readonly changedColumns: readonly string[];
  readonly actor: string;
}

export interface AuditEventView {
  readonly seq: number;
  readonly at: string;
  readonly actor: string;
  readonly action: string;
  readonly resource: string;
  readonly outcome: string;
  readonly reason: string;
  readonly traceId: string | null;
  readonly hash: string;
  /** Código del catálogo (en eventos `ac1`, derivado de la acción; no está sellado). */
  readonly code: string;
  /** 2 si código, trace id y detalle están dentro del MAC; 1 en los eventos anteriores. */
  readonly canonVersion: number;
  /** Texto legible generado por el servidor desde el código (i18n), nunca texto libre. */
  readonly name: string;
  readonly description: string;
  /** Detalle tipado sellado (solo `ac2`). */
  readonly detail: AuditDetail | null;
  /** Solo con `includeData=true`: los cambios de datos asociados por trace id. */
  readonly dataChanges?: readonly DataChangeView[];
}

export interface AuditPage {
  readonly items: readonly AuditEventView[];
  /** `seq` a pasar como `before` para la página siguiente (más antigua); `null` si no hay más. */
  readonly nextBefore: number | null;
}

export type AuditVerifyResult =
  | { readonly ok: true; readonly length: number; readonly head: string }
  | { readonly ok: false; readonly code: string };

export interface AuditQuery {
  readonly before?: number | undefined;
  readonly limit?: number | undefined;
  readonly action?: string | undefined;
  readonly outcome?: "success" | "failure" | "denied" | undefined;
  readonly code?: string | undefined;
  readonly actor?: string | undefined;
  readonly from?: Date | undefined;
  readonly to?: Date | undefined;
  readonly traceId?: string | undefined;
  /** Idioma de `name` y `description` (`es` por defecto). */
  readonly lang?: string | undefined;
  /** Agrega a cada evento los cambios de datos de su misma traza (vista unificada). */
  readonly includeData?: boolean | undefined;
}

const DATA_OPERATIONS = { I: "insert", U: "update", D: "delete" } as const;
const MAX_DATA_CHANGES = 500;

@Injectable()
export class AdminPlatformService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly notifications: NotificationService,
  ) {}

  async masterKeys(): Promise<{ items: readonly MasterKeyView[] }> {
    const rows = await this.prisma.masterKeyVersion.findMany({ orderBy: { version: "desc" } });
    return {
      items: rows.map((r) => ({
        version: r.version,
        state: r.state,
        kcv: r.kcv,
        provider: r.provider,
        activatedAt: r.activatedAt?.toISOString() ?? null,
        retiredAt: r.retiredAt?.toISOString() ?? null,
      })),
    };
  }

  async providers() {
    return { channels: await this.notifications.providerStatus() };
  }

  /** Últimos envíos del tenant (el destinatario ya está enmascarado en el ledger). */
  async ledger(caller: AdminPrincipal, limitRaw: number | undefined) {
    const rows = await this.prisma.notificationLog.findMany({
      where: { tenantId: caller.tenantId },
      orderBy: { createdAt: "desc" },
      take: pageLimit(limitRaw),
    });
    return {
      items: rows.map((r) => ({
        id: r.id,
        at: r.createdAt.toISOString(),
        channel: r.channel,
        provider: r.provider,
        recipient: r.recipientMasked,
        template: r.template,
        status: r.status,
        attempt: r.attempt,
        errorCode: r.errorCode,
      })),
    };
  }

  async auditEvents(caller: AdminPrincipal, q: AuditQuery): Promise<AuditPage> {
    const limit = pageLimit(q.limit);
    const locale = resolveLocale(q.lang);
    const rows = await this.prisma.auditEvent.findMany({
      where: {
        scope: `tenant:${caller.tenantPublicId}`,
        ...(q.before === undefined ? {} : { seq: { lt: q.before } }),
        ...(q.action === undefined ? {} : { action: { startsWith: q.action } }),
        ...(q.outcome === undefined ? {} : { outcome: q.outcome }),
        ...(q.code === undefined ? {} : { code: q.code }),
        ...(q.actor === undefined ? {} : { actor: q.actor }),
        ...(q.traceId === undefined ? {} : { traceId: q.traceId }),
        ...(q.from === undefined && q.to === undefined
          ? {}
          : {
              at: {
                ...(q.from === undefined ? {} : { gte: q.from }),
                ...(q.to === undefined ? {} : { lte: q.to }),
              },
            }),
      },
      orderBy: { seq: "desc" },
      take: limit + 1,
    });
    const items = rows.slice(0, limit);
    const changes =
      q.includeData === true
        ? await this.dataChanges(
            caller,
            items.map((r) => r.traceId),
          )
        : undefined;
    return {
      items: items.map((r) => {
        const code = isAuditCode(r.code)
          ? r.code
          : resolveAuditCode({
              action: r.action,
              resource: r.resource,
              outcome: r.outcome,
              reason: r.reason,
            });
        const stored: AuditDetail | null =
          r.canonVersion >= 2 && validateDetail(code, r.detail) ? r.detail : null;
        const shown =
          stored ??
          deriveDetail(code, {
            action: r.action,
            resource: r.resource,
            outcome: r.outcome,
            reason: r.reason,
          });
        const text = describeAuditEvent(code, locale, shown);
        return {
          seq: r.seq,
          at: r.at.toISOString(),
          actor: r.actor,
          action: r.action,
          resource: r.resource,
          outcome: r.outcome,
          reason: r.reason,
          traceId: r.traceId,
          hash: r.hash,
          code,
          canonVersion: r.canonVersion,
          name: text.name,
          description: text.description,
          detail: stored,
          ...(changes === undefined ? {} : { dataChanges: changes.get(r.traceId ?? "") ?? [] }),
        };
      }),
      nextBefore: rows.length > limit ? (items.at(-1)?.seq ?? null) : null,
    };
  }

  /** Cambios de datos de las trazas dadas: los del tenant y los de plataforma (sin tenant). */
  private async dataChanges(
    caller: AdminPrincipal,
    traceIds: readonly (string | null)[],
  ): Promise<Map<string, DataChangeView[]>> {
    const ids = [...new Set(traceIds.filter((t): t is string => t !== null))];
    const out = new Map<string, DataChangeView[]>();
    if (ids.length === 0) return out;
    const rows = await this.prisma.dataAuditLog.findMany({
      where: {
        traceId: { in: ids },
        OR: [{ tenantId: caller.tenantId }, { tenantId: null }],
      },
      orderBy: { seq: "asc" },
      take: MAX_DATA_CHANGES,
    });
    for (const r of rows) {
      const list = out.get(r.traceId ?? "") ?? [];
      list.push({
        seq: Number(r.seq),
        table: r.tableName,
        recordId: r.recordPublicId,
        operation: DATA_OPERATIONS[r.operation as keyof typeof DATA_OPERATIONS],
        version: r.audVersion,
        changedColumns: r.changedColumns,
        actor: r.actor,
      });
      out.set(r.traceId ?? "", list);
    }
    return out;
  }

  /** Recalcula la cadena del tenant: `ok:false` con el código si hay manipulación o un hueco. */
  async verifyAudit(caller: AdminPrincipal): Promise<AuditVerifyResult> {
    const scope = `tenant:${caller.tenantPublicId}`;
    let result: AuditVerifyResult;
    try {
      const { length, headHex } = await this.audit.verifyScope(scope);
      result = { ok: true, length, head: headHex };
    } catch (e) {
      if (!(e instanceof GuardianError)) throw e;
      result = { ok: false, code: e.code };
    }
    await this.audit.recordSafe({
      scope,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: "admin.audit.verify",
      resource: `tenant:${caller.tenantPublicId}`,
      outcome: result.ok ? "success" : "failure",
      ...(result.ok ? {} : { reason: result.code.slice(0, 60) }),
    });
    return result;
  }
}
