// Auditoría append-only con hash encadenado (spec/AUDIT-CHAIN.md). Patrón: repositorio de solo
// alta + cadena de MAC — el cálculo vive en el core (`auditChainHash`); aquí solo se persiste.
// Las altas concurrentes del mismo ámbito se serializan con la restricción única (scope, seq):
// quien pierde la carrera reintenta con el nuevo último evento.
import { Injectable, Logger } from "@nestjs/common";
import {
  AUDIT_CHAIN_GENESIS,
  auditChainHash,
  verifyAuditChain,
  type AuditOutcome,
  type SealedAuditEvent,
} from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { currentTraceId } from "../../common/http/request-context";
import {
  type AuditCode,
  type AuditDetail,
  deriveDetail,
  resolveAuditCode,
  validateDetail,
} from "./audit-codes";

export interface AuditInput {
  /** `tenant:<publicId>` o `scope:global`. */
  readonly scope: string;
  readonly tenantId?: string;
  readonly actor: string;
  readonly action: string;
  readonly resource?: string;
  readonly outcome: AuditOutcome;
  /** Código interno estable; nunca secretos ni PII. */
  readonly reason?: string;
  /** Origen del flujo (`native`); se guarda en el detalle de los códigos que lo declaran. */
  readonly origin?: string;
  /** Código del catálogo; si falta, se clasifica por `action`/`outcome`/`reason`. */
  readonly code?: AuditCode;
  /** Detalle tipado del código (ver `AUDIT_CODES`); si falta, se deriva de los campos del evento. */
  readonly detail?: AuditDetail;
}

export const GLOBAL_AUDIT_SCOPE = "scope:global";
const MAX_ATTEMPTS = 5;
const VERIFY_BATCH = 500;

function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}

@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  async record(input: AuditInput): Promise<void> {
    for (let attempt = 1; ; attempt++) {
      try {
        await this.append(input);
        return;
      } catch (e) {
        if (!isUniqueViolation(e) || attempt >= MAX_ATTEMPTS) throw e;
      }
    }
  }

  private async append(input: AuditInput): Promise<void> {
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    await this.prisma.$transaction(async (tx) => {
      const last = await tx.auditEvent.findFirst({
        where: { scope: input.scope },
        orderBy: { seq: "desc" },
        select: { seq: true, hash: true },
      });
      const seq = (last?.seq ?? 0) + 1;
      const prevHex = last?.hash ?? AUDIT_CHAIN_GENESIS;
      const at = this.clock.nowSeconds();
      const resource = input.resource ?? "";
      const reason = input.reason ?? "";
      // Canonicalización `ac2`: el código, el trace id y el detalle tipado entran al MAC.
      const code = input.code ?? resolveAuditCode(input);
      let detail = input.detail ?? deriveDetail(code, input);
      if (!validateDetail(code, detail)) {
        this.logger.warn(`El detalle del evento ${code} no cumple su esquema; se omite`);
        detail = {};
      }
      const traceId = currentTraceId() ?? "";
      const hash = auditChainHash(ring, version, input.scope, {
        seq,
        at,
        prevHex,
        actor: input.actor,
        action: input.action,
        resource,
        outcome: input.outcome,
        reason,
        v2: { code, traceId, detail },
      });
      await tx.auditEvent.create({
        data: {
          scope: input.scope,
          seq,
          at: new Date(at * 1000),
          tenantId: input.tenantId ?? null,
          actor: input.actor,
          action: input.action,
          resource,
          outcome: input.outcome,
          reason,
          traceId: traceId === "" ? null : traceId,
          prevHash: prevHex,
          hash,
          masterKeyVersion: version,
          code,
          detail: { ...detail },
          canonVersion: 2,
        },
      });
    });
  }

  /** Verifica la cadena completa de un ámbito por lotes; lanza `GuardianError` en el primer fallo. */
  async verifyScope(scope: string): Promise<{ length: number; headHex: string }> {
    let startSeq = 1;
    let anchorHex = AUDIT_CHAIN_GENESIS;
    let total = 0;
    for (;;) {
      const rows = await this.prisma.auditEvent.findMany({
        where: { scope, seq: { gte: startSeq } },
        orderBy: { seq: "asc" },
        take: VERIFY_BATCH,
      });
      if (rows.length === 0) return { length: total, headHex: anchorHex };
      const events: SealedAuditEvent[] = rows.map((r) => ({
        seq: r.seq,
        at: Math.floor(r.at.getTime() / 1000),
        prevHex: r.prevHash,
        actor: r.actor,
        action: r.action,
        resource: r.resource,
        outcome: r.outcome,
        reason: r.reason,
        version: r.masterKeyVersion,
        hashHex: r.hash,
        // `ac2` solo si el evento se selló así; un `ac2` sin código no valida (BAD_FORMAT).
        ...(r.canonVersion >= 2
          ? {
              v2: {
                code: r.code ?? "",
                traceId: r.traceId ?? "",
                detail: (r.detail ?? {}) as AuditDetail,
              },
            }
          : {}),
      }));
      const res = verifyAuditChain({
        ring: this.keys.auditVerifier,
        scope,
        events,
        startSeq,
        anchorHex,
      });
      total += res.length;
      anchorHex = res.headHex;
      startSeq += rows.length;
      if (rows.length < VERIFY_BATCH) return { length: total, headHex: anchorHex };
    }
  }

  /** Alta sin propagar errores: la auditoría de un rechazo no debe tapar el rechazo original. */
  async recordSafe(input: AuditInput): Promise<void> {
    try {
      await this.record(input);
    } catch {
      this.logger.error(`No se pudo registrar el evento de auditoría ${input.action}`);
    }
  }
}
