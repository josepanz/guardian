// Administración de recursos (APIs) del integrador, su catálogo de permisos y la asignación a roles
// (oleada 18b). Patrón: servicio de aplicación con validación pura (`resources/resource-rules.ts`),
// borrado lógico + restore y auditoría de cada cambio.
//  - el `identifier` es el `aud` del token y NO se cambia (rompería a los consumidores): se crea otro;
//  - todo es del tenant del administrador (anti-BOLA: un id ajeno es 404);
//  - un recurso restaurado vuelve `disabled`: hay que activarlo a propósito;
//  - borrar un permiso o un recurso quita sus asignaciones (vínculos físicos; el trigger de auditoría
//    de datos los registra) y deja de aparecer en los tokens de inmediato;
//  - un recurso tiene como máximo `MAX_PERMISSIONS_PER_RESOURCE` permisos: eso acota el claim.
import { ConflictException, Injectable } from "@nestjs/common";
import { Prisma, type ResourcePermission, type ResourceServer } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import {
  descriptionProblem,
  isValidResourceIdentifier,
  isValidResourcePermissionKey,
  MAX_PERMISSIONS_PER_RESOURCE,
  normalizeDescription,
  type PermissionDescription,
} from "../resources/resource-rules";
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

export interface ResourcePermissionView {
  readonly id: string;
  readonly key: string;
  readonly description: PermissionDescription | null;
}

export interface ResourceView {
  readonly id: string;
  readonly identifier: string;
  readonly name: string;
  readonly description: string | null;
  /** `active` | `disabled` | `deleted`. */
  readonly status: string;
  readonly deletedAt: string | null;
  readonly createdAt: string;
  readonly permissionsCount: number;
  /** Atributos extensibles declarados para la entidad `resource` (oleada 22). */
  readonly attributes: AttributeMap;
  /** Catálogo completo; solo en el detalle (el listado trae `permissionsCount`). */
  readonly permissions?: readonly ResourcePermissionView[];
}

export interface RoleGrantView {
  readonly roleId: string;
  readonly roleName: string;
  readonly permissions: readonly string[];
}

/** Permisos de un recurso asignados a un cliente M2M (20e). */
export interface ClientGrantView {
  readonly clientId: string;
  readonly clientName: string;
  readonly permissions: readonly string[];
}

export interface PermissionDraft {
  readonly key: string;
  readonly description?: unknown;
}

export interface CreateResourceInput {
  readonly identifier: string;
  readonly name: string;
  readonly description?: string | undefined;
  readonly permissions?: readonly PermissionDraft[] | undefined;
  readonly attributes?: Record<string, unknown> | undefined;
}

export interface UpdateResourceInput {
  readonly name?: string | undefined;
  readonly description?: string | null | undefined;
  readonly status?: "active" | "disabled" | undefined;
  readonly attributes?: Record<string, unknown> | undefined;
}

const unprocessable = (...reasons: string[]): never => {
  throw new PolicyViolationException("RESOURCE_INVALID", reasons);
};

@Injectable()
export class AdminResourcesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly attributes: AttributesService,
  ) {}

  private permView(p: ResourcePermission): ResourcePermissionView {
    return {
      id: p.publicId,
      key: p.key,
      description: normalizeDescription(p.description),
    };
  }

  private async livePermissions(resourceId: string): Promise<ResourcePermission[]> {
    const rows = await this.prisma.resourcePermission.findMany({
      where: { resourceId, deletedAt: null },
    });
    return rows.sort((a, b) => a.key.localeCompare(b.key));
  }

  private async view(r: ResourceServer, withPermissions: boolean): Promise<ResourceView> {
    const permissions = await this.livePermissions(r.id);
    return {
      id: r.publicId,
      identifier: r.identifier,
      name: r.name,
      description: r.description,
      status: r.deletedAt === null ? r.status : "deleted",
      deletedAt: r.deletedAt?.toISOString() ?? null,
      createdAt: r.createdAt.toISOString(),
      permissionsCount: permissions.length,
      attributes: (await this.attributes.forEntity(r.tenantId, "resource")).view(r.attributes),
      ...(withPermissions ? { permissions: permissions.map((p) => this.permView(p)) } : {}),
    };
  }

  private async find(tenantId: string, publicId: string, deleted = false): Promise<ResourceServer> {
    const row = await this.prisma.resourceServer.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, ...(deleted ? {} : { deletedAt: null }) },
    });
    return row ?? notFound();
  }

  private async findPermission(
    resource: ResourceServer,
    publicId: string,
  ): Promise<ResourcePermission> {
    const row = await this.prisma.resourcePermission.findFirst({
      where: { publicId: publicId.slice(0, 64), resourceId: resource.id, deletedAt: null },
    });
    return row ?? notFound();
  }

  async list(tenantId: string, opts: ListOptions): Promise<Page<ResourceView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.resourceServer.findMany({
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
      items: await Promise.all(page.items.map((r) => this.view(r, false))),
      nextCursor: page.nextCursor,
    };
  }

  async get(tenantId: string, publicId: string, withDeleted = false): Promise<ResourceView> {
    return this.view(await this.find(tenantId, publicId, withDeleted), true);
  }

  /** Valida y normaliza un lote de permisos nuevos; `existing` son las claves vivas del recurso. */
  private checkDrafts(
    drafts: readonly PermissionDraft[],
    existing: readonly string[],
  ): { key: string; description: PermissionDescription | null }[] {
    const problems = new Set<string>();
    const keys = drafts.map((d) => d.key);
    if (keys.some((k) => !isValidResourcePermissionKey(k))) problems.add("permissions.key");
    if (new Set([...keys, ...existing]).size !== keys.length + existing.length) {
      problems.add("permissions.duplicate");
    }
    if (drafts.some((d) => descriptionProblem(d.description) !== null)) {
      problems.add("permissions.description");
    }
    if (keys.length + existing.length > MAX_PERMISSIONS_PER_RESOURCE) {
      problems.add("permissions.limit");
    }
    if (problems.size > 0) unprocessable(...problems);
    return drafts.map((d) => ({ key: d.key, description: normalizeDescription(d.description) }));
  }

  private async write<T>(work: () => Promise<T>): Promise<T> {
    try {
      return await work();
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async create(admin: AdminPrincipal, input: CreateResourceInput): Promise<ResourceView> {
    const problems: string[] = [];
    if (!isValidResourceIdentifier(input.identifier)) problems.push("identifier");
    if (input.name.trim() === "" || input.name.length > 120) problems.push("name");
    if (input.description !== undefined && input.description.length > 500) {
      problems.push("description");
    }
    if (problems.length > 0) unprocessable(...problems);
    const drafts = this.checkDrafts(input.permissions ?? [], []);
    const initialAttributes = (await this.attributes.forEntity(admin.tenantId, "resource")).initial(
      input.attributes,
      "admin",
    );
    const row = await this.write(() =>
      this.prisma.$transaction(async (tx) => {
        const resource = await tx.resourceServer.create({
          data: {
            tenantId: admin.tenantId,
            identifier: input.identifier,
            name: input.name.trim(),
            description: input.description ?? null,
            attributes: toJson(initialAttributes),
          },
        });
        for (const d of drafts) {
          await tx.resourcePermission.create({
            data: {
              tenantId: admin.tenantId,
              resourceId: resource.id,
              key: d.key,
              ...(d.description === null ? {} : { description: d.description }),
            },
          });
        }
        return resource;
      }),
    );
    await auditAdmin(this.audit, admin, "resources", "create", row.publicId);
    return this.view(row, true);
  }

  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateResourceInput,
  ): Promise<ResourceView> {
    const current = await this.find(admin.tenantId, publicId);
    if (input.name !== undefined && (input.name.trim() === "" || input.name.length > 120)) {
      unprocessable("name");
    }
    if (input.description !== undefined && (input.description?.length ?? 0) > 500) {
      unprocessable("description");
    }
    const nextAttributes =
      input.attributes === undefined
        ? undefined
        : (await this.attributes.forEntity(admin.tenantId, "resource")).apply(
            current.attributes,
            input.attributes,
            "admin",
            "update",
          );
    const row = await this.prisma.resourceServer.update({
      where: { id: current.id },
      data: {
        ...(input.name === undefined ? {} : { name: input.name.trim() }),
        ...(input.description === undefined ? {} : { description: input.description }),
        ...(input.status === undefined ? {} : { status: input.status }),
        ...(nextAttributes === undefined ? {} : { attributes: toJson(nextAttributes) }),
      },
    });
    await auditAdmin(this.audit, admin, "resources", "update", row.publicId);
    return this.view(row, true);
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const current = await this.find(admin.tenantId, publicId);
    const permissions = await this.livePermissions(current.id);
    await this.prisma.$transaction(async (tx) => {
      await this.dropGrants(tx, permissions);
      await tx.resourceServer.update({
        where: { id: current.id },
        data: { status: "deleted", deletedAt: this.clock.nowDate() },
      });
    });
    await auditAdmin(this.audit, admin, "resources", "delete", current.publicId);
  }

  /** Restaura un recurso borrado: vuelve `disabled` y sin asignaciones (los permisos siguen en el catálogo). */
  async restore(admin: AdminPrincipal, publicId: string): Promise<ResourceView> {
    const current = await this.find(admin.tenantId, publicId, true);
    if (current.deletedAt === null) throw new ConflictException();
    const row = await this.write(() =>
      this.prisma.resourceServer.update({
        where: { id: current.id },
        data: { status: "disabled", deletedAt: null },
      }),
    );
    await auditAdmin(this.audit, admin, "resources", "restore", row.publicId);
    return this.view(row, true);
  }

  // ------------------------------------------------------------------ catálogo de permisos

  async addPermissions(
    admin: AdminPrincipal,
    publicId: string,
    drafts: readonly PermissionDraft[],
  ): Promise<ResourceView> {
    const resource = await this.find(admin.tenantId, publicId);
    const existing = (await this.livePermissions(resource.id)).map((p) => p.key);
    const checked = this.checkDrafts(drafts, existing);
    await this.write(() =>
      this.prisma.$transaction(async (tx) => {
        for (const d of checked) {
          await tx.resourcePermission.create({
            data: {
              tenantId: admin.tenantId,
              resourceId: resource.id,
              key: d.key,
              ...(d.description === null ? {} : { description: d.description }),
            },
          });
        }
      }),
    );
    await auditAdmin(this.audit, admin, "resources", "add-permissions", resource.publicId);
    return this.view(resource, true);
  }

  async updatePermission(
    admin: AdminPrincipal,
    publicId: string,
    permissionId: string,
    description: unknown,
  ): Promise<ResourceView> {
    const resource = await this.find(admin.tenantId, publicId);
    const permission = await this.findPermission(resource, permissionId);
    if (descriptionProblem(description) !== null) unprocessable("description");
    await this.prisma.resourcePermission.update({
      where: { id: permission.id },
      data: { description: normalizeDescription(description) ?? Prisma.DbNull },
    });
    await auditAdmin(this.audit, admin, "resources", "update-permission", resource.publicId);
    return this.view(resource, true);
  }

  async removePermission(
    admin: AdminPrincipal,
    publicId: string,
    permissionId: string,
  ): Promise<void> {
    const resource = await this.find(admin.tenantId, publicId);
    const permission = await this.findPermission(resource, permissionId);
    await this.prisma.$transaction(async (tx) => {
      await this.dropGrants(tx, [permission]);
      await tx.resourcePermission.update({
        where: { id: permission.id },
        data: { deletedAt: this.clock.nowDate() },
      });
    });
    await auditAdmin(this.audit, admin, "resources", "delete-permission", resource.publicId);
  }

  private async dropGrants(
    tx: Pick<PrismaService, "roleResourcePermission" | "clientResourcePermission">,
    permissions: readonly ResourcePermission[],
  ): Promise<void> {
    if (permissions.length === 0) return;
    const where = { resourcePermissionId: { in: permissions.map((p) => p.id) } };
    await tx.roleResourcePermission.deleteMany({ where });
    await tx.clientResourcePermission.deleteMany({ where });
  }

  // ------------------------------------------------------------------ asignación a roles

  /** Roles del tenant con permisos de este recurso (los roles sin asignación no aparecen). */
  async grants(tenantId: string, publicId: string): Promise<readonly RoleGrantView[]> {
    const resource = await this.find(tenantId, publicId);
    const catalog = await this.livePermissions(resource.id);
    if (catalog.length === 0) return [];
    const keyById = new Map(catalog.map((p) => [p.id, p.key]));
    const links = await this.prisma.roleResourcePermission.findMany({
      where: { tenantId, resourcePermissionId: { in: [...keyById.keys()] } },
    });
    if (links.length === 0) return [];
    const roles = await this.prisma.role.findMany({
      where: { tenantId, deletedAt: null, id: { in: [...new Set(links.map((l) => l.roleId))] } },
    });
    return roles
      .map((role) => ({
        roleId: role.publicId,
        roleName: role.name,
        permissions: links
          .filter((l) => l.roleId === role.id)
          .flatMap((l) => keyById.get(l.resourcePermissionId) ?? [])
          .sort(),
      }))
      .sort((a, b) => a.roleName.localeCompare(b.roleName));
  }

  /** Reemplaza los permisos de este recurso que tiene un rol (lista vacía = quita todos). */
  async setRolePermissions(
    admin: AdminPrincipal,
    publicId: string,
    rolePublicId: string,
    keys: readonly string[],
  ): Promise<RoleGrantView> {
    const resource = await this.find(admin.tenantId, publicId);
    const role = await this.prisma.role.findFirst({
      where: { publicId: rolePublicId.slice(0, 64), tenantId: admin.tenantId, deletedAt: null },
    });
    if (role === null) return notFound();
    const catalog = await this.livePermissions(resource.id);
    const wanted = [...new Set(keys)];
    const picked = catalog.filter((p) => wanted.includes(p.key));
    // Una clave fuera del catálogo del recurso no se acepta (nunca permisos de otro recurso).
    if (picked.length !== wanted.length) unprocessable("permissions");
    await this.prisma.$transaction(async (tx) => {
      // Solo los vínculos DE ESTE ROL con permisos DE ESTE recurso.
      await tx.roleResourcePermission.deleteMany({
        where: { roleId: role.id, resourcePermissionId: { in: catalog.map((p) => p.id) } },
      });
      for (const p of picked) {
        await tx.roleResourcePermission.create({
          data: { tenantId: admin.tenantId, roleId: role.id, resourcePermissionId: p.id },
        });
      }
    });
    await auditAdmin(this.audit, admin, "resources", "grant", resource.publicId);
    return {
      roleId: role.publicId,
      roleName: role.name,
      permissions: picked.map((p) => p.key).sort(),
    };
  }

  // ------------------------------------------------------------------ asignación a clientes M2M (20e)

  /** Clientes del tenant con permisos de este recurso (los sin asignación no aparecen). */
  async clientGrants(tenantId: string, publicId: string): Promise<readonly ClientGrantView[]> {
    const resource = await this.find(tenantId, publicId);
    const catalog = await this.livePermissions(resource.id);
    if (catalog.length === 0) return [];
    const keyById = new Map(catalog.map((p) => [p.id, p.key]));
    const links = await this.prisma.clientResourcePermission.findMany({
      where: { tenantId, resourcePermissionId: { in: [...keyById.keys()] } },
    });
    if (links.length === 0) return [];
    const clients = await this.prisma.client.findMany({
      where: { tenantId, deletedAt: null, id: { in: [...new Set(links.map((l) => l.clientId))] } },
    });
    return clients
      .map((client) => ({
        clientId: client.publicId,
        clientName: client.name,
        permissions: links
          .filter((l) => l.clientId === client.id)
          .flatMap((l) => keyById.get(l.resourcePermissionId) ?? [])
          .sort(),
      }))
      .sort((a, b) => a.clientName.localeCompare(b.clientName));
  }

  /**
   * Reemplaza los permisos de este recurso que tiene un cliente M2M (lista vacía = quita todos). Solo
   * un cliente con `client_credentials` y con el recurso en su allowlist `audiences` puede recibirlos;
   * quitar siempre se puede (limpieza). Una clave fuera del catálogo es 422.
   */
  async setClientPermissions(
    admin: AdminPrincipal,
    publicId: string,
    clientPublicId: string,
    keys: readonly string[],
  ): Promise<ClientGrantView> {
    const resource = await this.find(admin.tenantId, publicId);
    const client = await this.prisma.client.findFirst({
      where: { publicId: clientPublicId.slice(0, 64), tenantId: admin.tenantId, deletedAt: null },
    });
    if (client === null) return notFound();
    const catalog = await this.livePermissions(resource.id);
    const wanted = [...new Set(keys)];
    const picked = catalog.filter((p) => wanted.includes(p.key));
    if (picked.length !== wanted.length) unprocessable("permissions");
    if (picked.length > 0) {
      if (!client.grantTypes.includes("client_credentials")) unprocessable("client.grant");
      if (!client.audiences.includes(resource.identifier)) unprocessable("client.audience");
    }
    await this.prisma.$transaction(async (tx) => {
      await tx.clientResourcePermission.deleteMany({
        where: { clientId: client.id, resourcePermissionId: { in: catalog.map((p) => p.id) } },
      });
      for (const p of picked) {
        await tx.clientResourcePermission.create({
          data: { tenantId: admin.tenantId, clientId: client.id, resourcePermissionId: p.id },
        });
      }
    });
    await auditAdmin(this.audit, admin, "resources", "grant-client", resource.publicId);
    return {
      clientId: client.publicId,
      clientName: client.name,
      permissions: picked.map((p) => p.key).sort(),
    };
  }
}
