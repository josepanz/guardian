// Documentos legales vigentes y aceptaciones de las personas (oleada 19d). Patrón: servicio de
// dominio con el cálculo puro en `legal-rules.ts`. Reglas:
//  - "falta aceptar" se calcula siempre contra la base (nunca se cachea ni se confía en la UI): el
//    login lo pregunta al cerrar la autenticación y `claim` lo vuelve a verificar (fail-closed);
//  - la aceptación se escribe en la MISMA transacción que su evento `consent.accepted` (outbox);
//  - la aceptación es solo INSERT y no guarda IP ni User-Agent (mínimo dato personal);
//  - una carrera de doble envío (índice único usuario+documento) no es error: ya estaba aceptado.
import { Injectable } from "@nestjs/common";
import type { LegalDocument, Prisma } from "@prisma/client";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import {
  currentDocuments,
  missingAcceptance,
  normalizeContent,
  type LegalContent,
} from "./legal-rules";

export type AcceptanceVia = "login" | "register";

/** Vista pública de un documento vigente (lo que ve la persona; nunca datos de administración). */
export interface LegalDocumentPublic {
  readonly id: string;
  readonly type: string;
  readonly version: number;
  readonly required: boolean;
  readonly effectiveFrom: string;
  readonly content: LegalContent;
}

export interface LegalAcceptanceView {
  readonly documentId: string;
  readonly type: string;
  readonly version: number;
  readonly acceptedAt: string;
  /** La versión aceptada sigue siendo la vigente de su tipo. */
  readonly current: boolean;
}

export interface MyLegalView {
  readonly accepted: readonly LegalAcceptanceView[];
  readonly pending: readonly LegalDocumentPublic[];
}

interface Subject {
  readonly id: string;
  readonly publicId: string;
}

export const toPublic = (d: LegalDocument): LegalDocumentPublic => ({
  id: d.publicId,
  type: d.type,
  version: d.version,
  required: d.required,
  effectiveFrom: d.effectiveFrom.toISOString(),
  content: normalizeContent(d.content),
});

function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}

@Injectable()
export class LegalService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly events: WebhookEventsService,
    private readonly audit: AuditService,
  ) {}

  private liveDocuments(tenantId: string): Promise<LegalDocument[]> {
    return this.prisma.legalDocument.findMany({ where: { tenantId, deletedAt: null } });
  }

  /** Versiones vigentes de cada tipo (bloqueantes o informativas). */
  async current(tenantId: string): Promise<LegalDocument[]> {
    return currentDocuments(await this.liveDocuments(tenantId), this.clock.nowDate());
  }

  /** Documentos bloqueantes vigentes que esta persona todavía no aceptó. */
  async missingFor(tenantId: string, userId: string): Promise<LegalDocument[]> {
    const docs = await this.liveDocuments(tenantId);
    const now = this.clock.nowDate();
    const required = currentDocuments(docs, now).filter((d) => d.required);
    if (required.length === 0) return [];
    const done = await this.prisma.legalAcceptance.findMany({
      where: { userId, documentId: { in: required.map((d) => d.id) } },
    });
    return missingAcceptance(docs, new Set(done.map((a) => a.documentId)), now);
  }

  /**
   * Registro: las casillas obligatorias. Devuelve los documentos a registrar o falla con 422
   * `TERMS_REQUIRED` (la razón es la misma exista o no la cuenta: no revela nada).
   */
  async requireForRegistration(
    tenantId: string,
    acceptedIds: readonly string[] | undefined,
  ): Promise<LegalDocument[]> {
    const required = (await this.current(tenantId)).filter((d) => d.required);
    const given = new Set(acceptedIds ?? []);
    if (required.some((d) => !given.has(d.publicId))) {
      throw new PolicyViolationException("TERMS_REQUIRED", ["documents"]);
    }
    return required;
  }

  /** Escribe aceptaciones y sus eventos con el cliente transaccional `tx` (la misma del cambio). */
  async recordIn(
    tx: Prisma.TransactionClient,
    input: {
      readonly tenantId: string;
      readonly user: Subject;
      readonly docs: readonly LegalDocument[];
      readonly via: AcceptanceVia;
    },
  ): Promise<void> {
    const acceptedAt = this.clock.nowDate();
    for (const doc of input.docs) {
      await tx.legalAcceptance.create({
        data: {
          tenantId: input.tenantId,
          userId: input.user.id,
          documentId: doc.id,
          docType: doc.type,
          docVersion: doc.version,
          via: input.via,
          acceptedAt,
        },
      });
      await this.events.emit(tx, {
        tenantId: input.tenantId,
        type: "consent.accepted",
        subject: input.user.publicId,
        data: {
          id: input.user.publicId,
          documentType: doc.type,
          documentId: doc.publicId,
          version: doc.version,
          acceptedAt: acceptedAt.toISOString(),
        },
      });
    }
  }

  /**
   * Login: la persona aceptó `acceptedIds`; deben cubrir TODO lo que falta (si no, 422). Registra solo
   * lo que faltaba. Devuelve los documentos registrados.
   */
  async acceptMissing(
    tenant: { readonly id: string; readonly publicId: string },
    user: Subject,
    acceptedIds: readonly string[],
  ): Promise<LegalDocument[]> {
    const missing = await this.missingFor(tenant.id, user.id);
    const given = new Set(acceptedIds);
    if (missing.some((d) => !given.has(d.publicId))) {
      throw new PolicyViolationException("TERMS_REQUIRED", ["documents"]);
    }
    if (missing.length === 0) return [];
    try {
      await this.prisma.$transaction((tx) =>
        this.recordIn(tx, { tenantId: tenant.id, user, docs: missing, via: "login" }),
      );
    } catch (e) {
      if (isUniqueViolation(e)) return []; // doble envío: ya estaba aceptado
      throw e;
    }
    for (const doc of missing) {
      await this.audit.recordSafe({
        scope: `tenant:${tenant.publicId}`,
        tenantId: tenant.id,
        actor: `user:${user.publicId}`,
        action: "legal.accept",
        resource: `legal:${doc.publicId}`,
        outcome: "success",
      });
    }
    return missing;
  }

  /** "Mi cuenta": qué versiones aceptó la persona y cuándo, y lo que todavía le falta. */
  async myView(tenantId: string, userId: string): Promise<MyLegalView> {
    const rows = await this.prisma.legalAcceptance.findMany({
      where: { tenantId, userId },
      orderBy: { acceptedAt: "desc" },
    });
    const current = new Set((await this.current(tenantId)).map((d) => d.id));
    const missing = await this.missingFor(tenantId, userId);
    const docs = await this.prisma.legalDocument.findMany({
      where: { tenantId, id: { in: rows.map((r) => r.documentId) } },
    });
    const publicIds = new Map(docs.map((d) => [d.id, d.publicId]));
    return {
      accepted: rows.map((r) => ({
        documentId: publicIds.get(r.documentId) ?? "",
        type: r.docType,
        version: r.docVersion,
        acceptedAt: r.acceptedAt.toISOString(),
        current: current.has(r.documentId),
      })),
      pending: missing.map(toPublic),
    };
  }
}
