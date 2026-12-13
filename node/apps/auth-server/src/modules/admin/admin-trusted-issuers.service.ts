// Administración de emisores de confianza (`TrustedIssuer`) para token exchange y jwt-bearer.
// Patrón: servicio de aplicación con validación pura (`trusted-issuer-rules.ts`), borrado lógico y
// restore. Es una decisión de confianza sobre un tercero, así que la API exige step-up y la
// auditoría registra cada cambio. La JWKS se registra completa (no se descarga: sin SSRF) y se rota
// reemplazándola con `PATCH`. Un emisor restaurado vuelve `suspended`: hay que reactivarlo a propósito.
//  - `allowedClientIds` solo admite `client_id` vivos del MISMO tenant (anti-BOLA: no se puede
//    autorizar el cliente de otro tenant);
//  - `identitySourceId` (JIT) debe ser una fuente `trusted_issuer` viva del mismo tenant.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { Prisma, TrustedIssuer } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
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
import { issuerProblems } from "./trusted-issuer-rules";

export interface TrustedIssuerView {
  readonly id: string;
  readonly issuer: string;
  /** `active` | `suspended` | `deleted`. */
  readonly status: string;
  readonly deletedAt: string | null;
  /** JWKS registrada (solo claves públicas). */
  readonly jwks: unknown;
  readonly allowedAlgs: readonly string[];
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds: readonly string[];
  readonly subjectClaim: string;
  readonly requiredClaims: unknown;
  readonly claimMapping: unknown;
  /** Id público de la fuente `trusted_issuer` que decide el JIT, o `null`. */
  readonly identitySourceId: string | null;
  readonly createdAt: string;
}

export interface CreateTrustedIssuerInput {
  readonly issuer: string;
  readonly jwks: unknown;
  readonly allowedAlgs: readonly string[];
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds?: readonly string[] | undefined;
  readonly subjectClaim?: string | undefined;
  readonly requiredClaims?: unknown;
  readonly claimMapping?: unknown;
  readonly identitySourceId?: string | null | undefined;
}

export type UpdateTrustedIssuerInput = Partial<Omit<CreateTrustedIssuerInput, "issuer">>;

const json = (v: unknown): Prisma.InputJsonValue =>
  JSON.parse(JSON.stringify(v)) as Prisma.InputJsonValue;

@Injectable()
export class AdminTrustedIssuersService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {}

  private async view(r: TrustedIssuer): Promise<TrustedIssuerView> {
    const source =
      r.identitySourceId === null
        ? null
        : await this.prisma.identitySource.findFirst({ where: { id: r.identitySourceId } });
    return {
      id: r.publicId,
      issuer: r.issuer,
      status: r.deletedAt === null ? r.status : "deleted",
      deletedAt: r.deletedAt?.toISOString() ?? null,
      jwks: r.jwks,
      allowedAlgs: r.allowedAlgs,
      allowedAudiences: r.allowedAudiences,
      allowedClientIds: r.allowedClientIds,
      subjectClaim: r.subjectClaim,
      requiredClaims: r.requiredClaims,
      claimMapping: r.claimMapping,
      identitySourceId: source?.publicId ?? null,
      createdAt: r.createdAt.toISOString(),
    };
  }

  private async find(tenantId: string, publicId: string, deleted = false): Promise<TrustedIssuer> {
    const row = await this.prisma.trustedIssuer.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, ...(deleted ? {} : { deletedAt: null }) },
    });
    return row ?? notFound();
  }

  async list(tenantId: string, opts: ListOptions): Promise<Page<TrustedIssuerView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.trustedIssuer.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const page = toPage(rows, limit, (r) => r);
    return {
      items: await Promise.all(page.items.map((r) => this.view(r))),
      nextCursor: page.nextCursor,
    };
  }

  async get(tenantId: string, publicId: string, withDeleted = false): Promise<TrustedIssuerView> {
    return this.view(await this.find(tenantId, publicId, withDeleted));
  }

  /** `client_id` vivos del tenant y fuente JIT: referencias del mismo tenant, o 422. */
  private async references(
    tenantId: string,
    clientIds: readonly string[],
    sourcePublicId: string | null | undefined,
  ): Promise<{ sourceId: string | null }> {
    const problems: string[] = [];
    if (clientIds.length > 50 || new Set(clientIds).size !== clientIds.length) {
      problems.push("allowedClientIds");
    } else if (clientIds.length > 0) {
      const found = await this.prisma.client.findMany({
        where: { tenantId, deletedAt: null, clientId: { in: [...clientIds] } },
      });
      if (found.length !== clientIds.length) problems.push("allowedClientIds");
    }
    let sourceId: string | null = null;
    if (sourcePublicId !== undefined && sourcePublicId !== null) {
      const source = await this.prisma.identitySource.findFirst({
        where: {
          publicId: sourcePublicId.slice(0, 64),
          tenantId,
          kind: "trusted_issuer",
          deletedAt: null,
        },
      });
      if (source === null) problems.push("identitySourceId");
      else sourceId = source.id;
    }
    if (problems.length > 0) throw new PolicyViolationException("TRUSTED_ISSUER_INVALID", problems);
    return { sourceId };
  }

  private async write<T>(work: () => Promise<T>): Promise<T> {
    try {
      return await work();
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async create(admin: AdminPrincipal, input: CreateTrustedIssuerInput): Promise<TrustedIssuerView> {
    const draft = {
      issuer: input.issuer,
      jwks: input.jwks,
      allowedAlgs: input.allowedAlgs,
      allowedAudiences: input.allowedAudiences,
      subjectClaim: input.subjectClaim ?? "sub",
      requiredClaims: input.requiredClaims ?? {},
      claimMapping: input.claimMapping ?? {},
    };
    const { problems, jwks } = issuerProblems(draft, { isProduction: this.config.isProduction });
    if (problems.length > 0 || jwks === undefined) {
      throw new PolicyViolationException("TRUSTED_ISSUER_INVALID", problems);
    }
    const clientIds = input.allowedClientIds ?? [];
    const { sourceId } = await this.references(admin.tenantId, clientIds, input.identitySourceId);
    const row = await this.write(() =>
      this.prisma.trustedIssuer.create({
        data: {
          tenantId: admin.tenantId,
          issuer: draft.issuer,
          jwks: json({ keys: jwks.keys }),
          allowedAlgs: [...draft.allowedAlgs],
          allowedAudiences: [...draft.allowedAudiences],
          allowedClientIds: [...clientIds],
          subjectClaim: draft.subjectClaim,
          requiredClaims: json(draft.requiredClaims),
          claimMapping: json(draft.claimMapping),
          identitySourceId: sourceId,
        },
      }),
    );
    await auditAdmin(this.audit, admin, "trusted-issuers", "create", row.publicId);
    return this.view(row);
  }

  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateTrustedIssuerInput,
  ): Promise<TrustedIssuerView> {
    const current = await this.find(admin.tenantId, publicId);
    const draft = {
      issuer: current.issuer,
      jwks: input.jwks ?? current.jwks,
      allowedAlgs: input.allowedAlgs ?? current.allowedAlgs,
      allowedAudiences: input.allowedAudiences ?? current.allowedAudiences,
      subjectClaim: input.subjectClaim ?? current.subjectClaim,
      requiredClaims: input.requiredClaims ?? current.requiredClaims,
      claimMapping: input.claimMapping ?? current.claimMapping,
    };
    const { problems, jwks } = issuerProblems(draft, { isProduction: this.config.isProduction });
    if (problems.length > 0 || jwks === undefined) {
      throw new PolicyViolationException("TRUSTED_ISSUER_INVALID", problems);
    }
    const clientIds = input.allowedClientIds ?? current.allowedClientIds;
    const sourceChange = input.identitySourceId;
    const { sourceId } = await this.references(
      admin.tenantId,
      clientIds,
      sourceChange === undefined ? await this.currentSourcePublicId(current) : sourceChange,
    );
    const row = await this.write(() =>
      this.prisma.trustedIssuer.update({
        where: { id: current.id },
        data: {
          jwks: json({ keys: jwks.keys }),
          allowedAlgs: [...draft.allowedAlgs],
          allowedAudiences: [...draft.allowedAudiences],
          allowedClientIds: [...clientIds],
          subjectClaim: draft.subjectClaim,
          requiredClaims: json(draft.requiredClaims),
          claimMapping: json(draft.claimMapping),
          identitySourceId: sourceId,
        },
      }),
    );
    await auditAdmin(this.audit, admin, "trusted-issuers", "update", row.publicId);
    return this.view(row);
  }

  private async currentSourcePublicId(row: TrustedIssuer): Promise<string | null> {
    if (row.identitySourceId === null) return null;
    const s = await this.prisma.identitySource.findFirst({ where: { id: row.identitySourceId } });
    return s?.publicId ?? null;
  }

  async setStatus(
    admin: AdminPrincipal,
    publicId: string,
    status: "active" | "suspended",
  ): Promise<TrustedIssuerView> {
    const current = await this.find(admin.tenantId, publicId);
    const row = await this.prisma.trustedIssuer.update({
      where: { id: current.id },
      data: { status },
    });
    await auditAdmin(
      this.audit,
      admin,
      "trusted-issuers",
      status === "active" ? "enable" : "disable",
      row.publicId,
    );
    return this.view(row);
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const current = await this.find(admin.tenantId, publicId);
    await this.prisma.trustedIssuer.update({
      where: { id: current.id },
      data: { status: "revoked", deletedAt: this.clock.nowDate() },
    });
    await auditAdmin(this.audit, admin, "trusted-issuers", "delete", current.publicId);
  }

  async restore(admin: AdminPrincipal, publicId: string): Promise<TrustedIssuerView> {
    const current = await this.find(admin.tenantId, publicId, true);
    if (current.deletedAt === null) throw new ConflictException();
    const row = await this.write(() =>
      this.prisma.trustedIssuer.update({
        where: { id: current.id },
        data: { status: "suspended", deletedAt: null },
      }),
    );
    await auditAdmin(this.audit, admin, "trusted-issuers", "restore", row.publicId);
    return this.view(row);
  }
}
