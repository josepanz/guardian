// Administración de los documentos legales versionados del tenant (oleada 19d): publicar una versión
// nueva, ver aceptaciones agregadas, listar/exportar quién aceptó (permisos aparte). Patrón: servicio
// de aplicación con validación pura (`legal/legal-rules.ts`), borrado lógico + restore y auditoría.
//  - una versión publicada es INMUTABLE (evidencia de lo que se aceptó): para cambiar algo se publica
//    otra; el número de versión lo asigna el servidor (máximo histórico + 1, jamás se reutiliza);
//  - publicar no borra las anteriores y la vigencia solo puede avanzar (`effectiveFrom` no retrocede
//    respecto de la última versión del mismo tipo);
//  - los conteos son agregados; la lista de personas y el CSV exigen permisos propios y el CSV queda
//    auditado.
import { ConflictException, Injectable } from "@nestjs/common";
import type { LegalDocument } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { toCsv } from "../email-rules/email-rules-csv";
import {
  contentProblems,
  currentDocuments,
  isLegalType,
  normalizeContent,
  type LegalContent,
} from "../legal/legal-rules";
import {
  auditAdmin,
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  type Page,
  pageLimit,
  toPage,
} from "./admin-support";

export interface LegalDocumentView {
  readonly id: string;
  readonly type: string;
  readonly version: number;
  readonly required: boolean;
  readonly effectiveFrom: string;
  readonly content: LegalContent;
  /** `current` = vigente hoy; `scheduled` = su vigencia empieza más adelante; `superseded` = hay una más nueva vigente. */
  readonly state: "current" | "scheduled" | "superseded" | "deleted";
  readonly deletedAt: string | null;
  readonly createdAt: string;
  /** Personas que aceptaron esta versión (agregado, sin identidades). */
  readonly acceptedCount: number;
}

export interface LegalAcceptanceRow {
  readonly userId: string;
  readonly email: string;
  readonly acceptedAt: string;
  readonly via: string;
}

export interface PublishLegalInput {
  readonly type: string;
  readonly required?: boolean | undefined;
  readonly effectiveFrom?: string | undefined;
  readonly content: unknown;
}

/** Tope de filas del CSV: acota memoria y tiempo de una exportación. */
export const MAX_LEGAL_EXPORT_ROWS = 50_000;
const EXPORT_PAGE = 500;
const MAX_FUTURE_DAYS = 366;

const unprocessable = (...reasons: string[]): never => {
  throw new PolicyViolationException("LEGAL_INVALID", reasons);
};

@Injectable()
export class AdminLegalService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {}

  private async view(d: LegalDocument, current: ReadonlySet<string>): Promise<LegalDocumentView> {
    const now = this.clock.nowDate();
    const state: LegalDocumentView["state"] =
      d.deletedAt !== null
        ? "deleted"
        : d.effectiveFrom.getTime() > now.getTime()
          ? "scheduled"
          : current.has(d.id)
            ? "current"
            : "superseded";
    return {
      id: d.publicId,
      type: d.type,
      version: d.version,
      required: d.required,
      effectiveFrom: d.effectiveFrom.toISOString(),
      content: normalizeContent(d.content),
      state,
      deletedAt: d.deletedAt?.toISOString() ?? null,
      createdAt: d.createdAt.toISOString(),
      acceptedCount: await this.prisma.legalAcceptance.count({ where: { documentId: d.id } }),
    };
  }

  private async currentIds(tenantId: string): Promise<Set<string>> {
    const live = await this.prisma.legalDocument.findMany({ where: { tenantId, deletedAt: null } });
    return new Set(currentDocuments(live, this.clock.nowDate()).map((d) => d.id));
  }

  private async find(tenantId: string, publicId: string, deleted = false): Promise<LegalDocument> {
    const row = await this.prisma.legalDocument.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, ...(deleted ? {} : { deletedAt: null }) },
    });
    return row ?? notFound();
  }

  async list(tenantId: string, opts: ListOptions): Promise<Page<LegalDocumentView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.legalDocument.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const page = toPage(rows, limit, (r) => r);
    const current = await this.currentIds(tenantId);
    return {
      items: await Promise.all(page.items.map((r) => this.view(r, current))),
      nextCursor: page.nextCursor,
    };
  }

  async get(tenantId: string, publicId: string): Promise<LegalDocumentView> {
    return this.view(await this.find(tenantId, publicId, true), await this.currentIds(tenantId));
  }

  /** Publica una versión NUEVA del tipo dado (nunca edita una existente). */
  async publish(admin: AdminPrincipal, input: PublishLegalInput): Promise<LegalDocumentView> {
    const problems: string[] = [];
    if (!isLegalType(input.type)) problems.push("type");
    problems.push(...contentProblems(input.content));
    const now = this.clock.nowDate();
    let effectiveFrom = now;
    if (input.effectiveFrom !== undefined) {
      effectiveFrom = new Date(input.effectiveFrom);
      if (
        Number.isNaN(effectiveFrom.getTime()) ||
        effectiveFrom.getTime() > now.getTime() + MAX_FUTURE_DAYS * 86_400_000
      ) {
        problems.push("effectiveFrom");
      }
    }
    if (problems.length > 0) unprocessable(...new Set(problems));
    const history = await this.prisma.legalDocument.findMany({
      where: { tenantId: admin.tenantId, type: input.type },
    });
    const lastVersion = history.reduce((max, d) => Math.max(max, d.version), 0);
    const lastStart = history
      .filter((d) => d.deletedAt === null)
      .reduce((max, d) => Math.max(max, d.effectiveFrom.getTime()), 0);
    // La vigencia solo avanza: una versión nueva no puede quedar "antes" de la que reemplaza.
    if (input.effectiveFrom !== undefined && effectiveFrom.getTime() < lastStart) {
      unprocessable("effectiveFrom");
    }
    if (input.effectiveFrom === undefined && lastStart > now.getTime()) {
      effectiveFrom = new Date(lastStart);
    }
    let row: LegalDocument;
    try {
      row = await this.prisma.legalDocument.create({
        data: {
          tenantId: admin.tenantId,
          type: input.type,
          version: lastVersion + 1,
          content: normalizeContent(input.content),
          required: input.required ?? true,
          effectiveFrom,
        },
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
    await auditAdmin(this.audit, admin, "legal", "create", row.publicId);
    return this.view(row, await this.currentIds(admin.tenantId));
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const current = await this.find(admin.tenantId, publicId);
    await this.prisma.legalDocument.update({
      where: { id: current.id },
      data: { deletedAt: this.clock.nowDate() },
    });
    await auditAdmin(this.audit, admin, "legal", "delete", current.publicId);
  }

  async restore(admin: AdminPrincipal, publicId: string): Promise<LegalDocumentView> {
    const current = await this.find(admin.tenantId, publicId, true);
    const row =
      current.deletedAt === null
        ? current
        : await this.prisma.legalDocument.update({
            where: { id: current.id },
            data: { deletedAt: null },
          });
    await auditAdmin(this.audit, admin, "legal", "restore", row.publicId);
    return this.view(row, await this.currentIds(admin.tenantId));
  }

  private async rows(
    tenantId: string,
    doc: LegalDocument,
    afterId: string | undefined,
    take: number,
  ): Promise<{ id: string; row: LegalAcceptanceRow }[]> {
    const found = await this.prisma.legalAcceptance.findMany({
      where: {
        tenantId,
        documentId: doc.id,
        ...(afterId === undefined ? {} : { id: { gt: afterId } }),
      },
      orderBy: { id: "asc" },
      take,
    });
    const users = await this.prisma.user.findMany({
      where: { tenantId, id: { in: found.map((a) => a.userId) } },
    });
    const byId = new Map(users.map((u) => [u.id, u]));
    return found.map((a) => ({
      id: a.id,
      row: {
        userId: byId.get(a.userId)?.publicId ?? "",
        email: byId.get(a.userId)?.email ?? "",
        acceptedAt: a.acceptedAt.toISOString(),
        via: a.via,
      },
    }));
  }

  /** Quién aceptó una versión (permiso `legal:users`, verificado en el controlador). */
  async acceptances(
    tenantId: string,
    publicId: string,
    opts: ListOptions,
  ): Promise<Page<LegalAcceptanceRow>> {
    const doc = await this.find(tenantId, publicId, true);
    const limit = pageLimit(opts.limit);
    const found = await this.rows(tenantId, doc, decodeCursor(opts.cursor), limit + 1);
    const items = found.slice(0, limit);
    const last = found.length > limit ? items.at(-1) : undefined;
    return {
      items: items.map((r) => r.row),
      nextCursor: last === undefined ? null : Buffer.from(last.id, "utf8").toString("base64url"),
    };
  }

  /** CSV de aceptaciones de una versión (permiso `legal:export`); auditado. */
  async exportCsv(
    admin: AdminPrincipal,
    publicId: string,
  ): Promise<{ filename: string; csv: string; truncated: boolean }> {
    const doc = await this.find(admin.tenantId, publicId, true);
    const out: (string | number)[][] = [
      ["documentType", "version", "userId", "email", "acceptedAt", "via"],
    ];
    let after: string | undefined;
    let truncated = false;
    for (;;) {
      const batch = await this.rows(admin.tenantId, doc, after, EXPORT_PAGE);
      for (const { row } of batch) {
        if (out.length - 1 >= MAX_LEGAL_EXPORT_ROWS) {
          truncated = true;
          break;
        }
        out.push([doc.type, doc.version, row.userId, row.email, row.acceptedAt, row.via]);
      }
      if (truncated || batch.length < EXPORT_PAGE) break;
      after = batch.at(-1)?.id;
    }
    await auditAdmin(this.audit, admin, "legal", "export", doc.publicId);
    return {
      filename: `legal-${doc.type}-v${String(doc.version)}-acceptances.csv`,
      csv: toCsv(out),
      truncated,
    };
  }
}
