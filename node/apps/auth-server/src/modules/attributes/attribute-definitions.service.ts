// Administración de las DEFINICIONES de atributos extensibles de un tenant (oleada 22). Patrón: servicio
// de aplicación — todo acotado por `tenantId` (404 para lo ajeno), validación pura con razones cerradas
// (422 `ATTRIBUTE_INVALID`), borrado lógico + restore y auditoría. `entity`, `key` y `type` son
// inmutables: cambiarlos invalidaría lo ya guardado; para eso se da de baja y se crea otra.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import { Prisma, type AttributeDefinition } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import {
  auditAdmin,
  decodeCursor,
  isUniqueViolation,
  notFound,
  pageLimit,
  toPage,
  type ListOptions,
  type Page,
} from "../admin/admin-support";
import { ATTRIBUTE_ENTITIES, MAX_FIELDS_PER_ENTITY, definitionProblems } from "./attribute-rules";

export const ATTRIBUTE_INVALID = "ATTRIBUTE_INVALID";

export interface AttributeDefinitionView {
  readonly id: string;
  readonly entity: string;
  readonly key: string;
  readonly label: Record<string, string>;
  readonly type: string;
  readonly required: boolean;
  readonly defaultValue: unknown;
  readonly maxLength: number | null;
  readonly min: number | null;
  readonly max: number | null;
  readonly pattern: string | null;
  readonly options: readonly string[];
  readonly editableBy: string;
  readonly pii: boolean;
  readonly claim: { name: string; scope: string } | null;
  readonly position: number;
  readonly deletedAt: string | null;
  readonly createdAt: string;
}

export interface AttributeDefinitionInput {
  readonly entity: string;
  readonly key: string;
  readonly label: unknown;
  readonly type: string;
  readonly required?: boolean | undefined;
  readonly defaultValue?: unknown;
  readonly maxLength?: number | null | undefined;
  readonly min?: number | null | undefined;
  readonly max?: number | null | undefined;
  readonly pattern?: string | null | undefined;
  readonly options?: readonly string[] | undefined;
  readonly editableBy?: string | undefined;
  readonly pii?: boolean | undefined;
  readonly claim?: { name: string; scope: string } | null | undefined;
  readonly position?: number | undefined;
}

/** Parche: todo opcional salvo lo inmutable (que no se puede tocar). */
export type AttributeDefinitionPatch = Partial<
  Omit<AttributeDefinitionInput, "entity" | "key" | "type">
>;

const view = (r: AttributeDefinition): AttributeDefinitionView => ({
  id: r.publicId,
  entity: r.entity,
  key: r.key,
  label: (r.label ?? {}) as Record<string, string>,
  type: r.type,
  required: r.required,
  defaultValue: r.defaultValue ?? null,
  maxLength: r.maxLength,
  min: r.minValue,
  max: r.maxValue,
  pattern: r.pattern,
  options: r.options,
  editableBy: r.editableBy,
  pii: r.pii,
  claim: (r.claim as { name: string; scope: string } | null) ?? null,
  position: r.position,
  deletedAt: r.deletedAt?.toISOString() ?? null,
  createdAt: r.createdAt.toISOString(),
});

const unprocessable = (...reasons: readonly string[]): never => {
  throw new PolicyViolationException(ATTRIBUTE_INVALID, reasons);
};

@Injectable()
export class AttributeDefinitionsService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  private async find(
    tenantId: string,
    publicId: string,
    withDeleted = false,
  ): Promise<AttributeDefinition> {
    const row = await this.prisma.attributeDefinition.findFirst({
      where: {
        tenantId,
        publicId: publicId.slice(0, 64),
        ...(withDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async list(
    tenantId: string,
    opts: ListOptions & { readonly entity?: string | undefined },
  ): Promise<Page<AttributeDefinitionView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    if (
      opts.entity !== undefined &&
      !(ATTRIBUTE_ENTITIES as readonly string[]).includes(opts.entity)
    ) {
      return unprocessable("entity");
    }
    const rows = await this.prisma.attributeDefinition.findMany({
      where: {
        tenantId,
        ...(opts.entity === undefined ? {} : { entity: opts.entity }),
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, view);
  }

  async get(tenantId: string, publicId: string): Promise<AttributeDefinitionView> {
    return view(await this.find(tenantId, publicId, true));
  }

  private async assertRoom(tenantId: string, entity: string): Promise<void> {
    const live = await this.prisma.attributeDefinition.count({
      where: { tenantId, entity, deletedAt: null },
    });
    if (live >= MAX_FIELDS_PER_ENTITY) unprocessable("attributes.tooMany");
  }

  async create(
    admin: AdminPrincipal,
    input: AttributeDefinitionInput,
  ): Promise<AttributeDefinitionView> {
    const problems = definitionProblems(input, this.config.mapping.allowedClaims);
    if (problems.length > 0) unprocessable(...problems);
    await this.assertRoom(admin.tenantId, input.entity);
    try {
      const row = await this.prisma.attributeDefinition.create({
        data: this.data(admin.tenantId, input, false),
      });
      await auditAdmin(this.audit, admin, "attributes", "create", row.publicId);
      return view(row);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    admin: AdminPrincipal,
    publicId: string,
    patch: AttributeDefinitionPatch,
  ): Promise<AttributeDefinitionView> {
    const row = await this.find(admin.tenantId, publicId);
    const merged = {
      ...this.toInput(row),
      ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)),
    };
    const problems = definitionProblems(merged, this.config.mapping.allowedClaims);
    if (problems.length > 0) unprocessable(...problems);
    const updated = await this.prisma.attributeDefinition.update({
      where: { id: row.id },
      data: this.data(admin.tenantId, merged, true),
    });
    await auditAdmin(this.audit, admin, "attributes", "update", updated.publicId);
    return view(updated);
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const row = await this.find(admin.tenantId, publicId);
    await this.prisma.attributeDefinition.update({
      where: { id: row.id },
      data: { deletedAt: new Date() },
    });
    await auditAdmin(this.audit, admin, "attributes", "delete", row.publicId);
  }

  /** Restaura una baja: 409 si no estaba borrada o si la clave ya la ocupa otra definición viva. */
  async restore(admin: AdminPrincipal, publicId: string): Promise<AttributeDefinitionView> {
    const row = await this.find(admin.tenantId, publicId, true);
    if (row.deletedAt === null) throw new ConflictException();
    await this.assertRoom(admin.tenantId, row.entity);
    // La clave no se reutiliza mientras haya otra definición viva (la base lo exige con un único parcial).
    const clash = await this.prisma.attributeDefinition.findFirst({
      where: { tenantId: admin.tenantId, entity: row.entity, key: row.key, deletedAt: null },
    });
    if (clash !== null) throw new ConflictException();
    try {
      const restored = await this.prisma.attributeDefinition.update({
        where: { id: row.id },
        data: { deletedAt: null },
      });
      await auditAdmin(this.audit, admin, "attributes", "restore", restored.publicId);
      return view(restored);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  private toInput(r: AttributeDefinition): AttributeDefinitionInput {
    return {
      entity: r.entity,
      key: r.key,
      label: r.label,
      type: r.type,
      required: r.required,
      defaultValue: r.defaultValue ?? undefined,
      maxLength: r.maxLength,
      min: r.minValue,
      max: r.maxValue,
      pattern: r.pattern,
      options: r.options,
      editableBy: r.editableBy,
      pii: r.pii,
      claim: (r.claim as { name: string; scope: string } | null) ?? null,
      position: r.position,
    };
  }

  private data(
    tenantId: string,
    i: AttributeDefinitionInput,
    forUpdate: boolean,
  ): Prisma.AttributeDefinitionUncheckedCreateInput {
    // Un JSON nulo se escribe como `DbNull` solo al editar; al crear se omite (la columna queda NULL).
    const json = (name: string, v: unknown): Record<string, unknown> =>
      v === null || v === undefined ? (forUpdate ? { [name]: Prisma.DbNull } : {}) : { [name]: v };
    const label = i.label as Record<string, string>;
    return {
      tenantId,
      entity: i.entity,
      key: i.key,
      label: { es: label.es ?? "", en: label.en ?? "", pt: label.pt ?? "" },
      type: i.type,
      required: i.required === true,
      ...json("defaultValue", i.defaultValue),
      maxLength: i.maxLength ?? null,
      minValue: i.min ?? null,
      maxValue: i.max ?? null,
      pattern: i.pattern ?? null,
      options: [...(i.options ?? [])],
      editableBy: i.editableBy ?? "admin",
      pii: i.pii === true,
      ...json("claim", i.claim),
      position: i.position ?? 100,
    };
  }
}
