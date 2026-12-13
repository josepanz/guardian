// Operación de la plataforma y auditoría para la consola. Patrón: servicio de lectura — nunca
// devuelve material de clave ni credenciales: master keys (versión, estado, KCV), proveedores de
// notificación (nombre y estado del circuito), ledger de envíos (destinatario ya enmascarado) y
// eventos de la cadena de auditoría del tenant con su verificación.
import { Injectable } from "@nestjs/common";
import { GuardianError } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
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
}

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
    const rows = await this.prisma.auditEvent.findMany({
      where: {
        scope: `tenant:${caller.tenantPublicId}`,
        ...(q.before === undefined ? {} : { seq: { lt: q.before } }),
        ...(q.action === undefined ? {} : { action: { startsWith: q.action } }),
        ...(q.outcome === undefined ? {} : { outcome: q.outcome }),
      },
      orderBy: { seq: "desc" },
      take: limit + 1,
    });
    const items = rows.slice(0, limit);
    return {
      items: items.map((r) => ({
        seq: r.seq,
        at: r.at.toISOString(),
        actor: r.actor,
        action: r.action,
        resource: r.resource,
        outcome: r.outcome,
        reason: r.reason,
        traceId: r.traceId,
        hash: r.hash,
      })),
      nextBefore: rows.length > limit ? (items.at(-1)?.seq ?? null) : null,
    };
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
