// Administración de roles, catálogo de permisos y asignaciones. Patrón: servicio de aplicación.
// Reglas de seguridad:
//  - anti-escalada: nadie concede (a un rol o a un usuario) permisos que no tiene;
//  - los roles de sistema no se editan ni se borran (409);
//  - asignar un rol privilegiado y conceder permisos directos pasan por maker-checker si está
//    activo; si no, se aplican directo;
//  - las asignaciones valen solo en su tenant y pueden vencer (`expiresAt`, futuro);
//  - ABAC: las condiciones de un permiso directo se validan contra el conjunto cerrado
//    {tenantId, ownerId, ipRange}.
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  type OnModuleInit,
} from "@nestjs/common";
import { Prisma, type Permission, type Role } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { AuthorizationService } from "../authz/authorization.service";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { allPermissionsGranted, isValidPermissionKey } from "../authz/permission-matcher";
import { PolicyEvaluator } from "../authz/policy-evaluator";
import {
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toPage,
  type Page,
} from "./admin-support";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson, type EntityAttributes } from "../attributes/attributes.service";
import { MakerCheckerService, type MakerPayload } from "./maker-checker.service";

export interface RoleView {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly system: boolean;
  readonly privileged: boolean;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly permissions: readonly string[];
  /** Atributos extensibles declarados para la entidad `role` (oleada 22). */
  readonly attributes: AttributeMap;
}

export interface PermissionView {
  readonly id: string;
  readonly key: string;
  readonly description: string | null;
  readonly status: string;
  readonly deletedAt: string | null;
}

export type ChangeResult =
  { readonly status: "applied" } | { readonly status: "pending"; readonly requestId: string };

const permView = (p: Permission): PermissionView => ({
  id: p.id,
  key: p.key,
  description: p.description,
  status: p.status,
  deletedAt: p.deletedAt?.toISOString() ?? null,
});

@Injectable()
export class AdminRolesService implements OnModuleInit {
  private readonly policy = new PolicyEvaluator();

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly authz: AuthorizationService,
    private readonly makerChecker: MakerCheckerService,
    private readonly events: WebhookEventsService,
    private readonly attributes: AttributesService,
  ) {}

  onModuleInit(): void {
    this.makerChecker.register("role.assign", (p, maker) =>
      this.applyRoleAssignment(p, maker.userPublicId),
    );
    this.makerChecker.register("permission.grant", (p, maker) =>
      this.applyPermissionGrant(p, maker.userPublicId),
    );
  }

  private record(caller: AdminPrincipal, action: string, resource: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: `admin.${action}`,
      resource,
      outcome: "success",
    });
  }

  // ------------------------------------------------------------------ catálogo

  async listPermissions(opts: ListOptions): Promise<Page<PermissionView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.permission.findMany({
      where: {
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, permView);
  }

  async createPermission(
    caller: AdminPrincipal,
    input: { key: string; description?: string | undefined },
  ): Promise<PermissionView> {
    if (!isValidPermissionKey(input.key)) throw new BadRequestException();
    try {
      const row = await this.prisma.permission.create({
        data: { key: input.key, description: input.description ?? null },
      });
      await this.record(caller, "permissions.create", `permission:${row.id}`);
      return permView(row);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  private async findPermission(id: string): Promise<Permission> {
    const row = await this.prisma.permission.findFirst({
      where: { id: id.slice(0, 64), deletedAt: null },
    });
    return row ?? notFound();
  }

  /** Cambia la descripción y/o el estado (`active` | `disabled`) de un permiso del catálogo. */
  async updatePermission(
    caller: AdminPrincipal,
    id: string,
    input: { description?: string | undefined; status?: "active" | "disabled" | undefined },
  ): Promise<PermissionView> {
    const row = await this.findPermission(id);
    const updated = await this.prisma.permission.update({
      where: { id: row.id },
      data: {
        ...(input.description === undefined ? {} : { description: input.description }),
        ...(input.status === undefined ? {} : { status: input.status }),
      },
    });
    await this.record(caller, "permissions.update", `permission:${updated.id}`);
    return permView(updated);
  }

  /** Borrado lógico; un permiso asignado a un rol o a un usuario no se borra (409). */
  async deletePermission(caller: AdminPrincipal, id: string): Promise<void> {
    const row = await this.findPermission(id);
    await this.prisma.$transaction(async (tx) => {
      const assigned =
        (await tx.rolePermission.count({ where: { permissionId: row.id } })) +
        (await tx.userPermission.count({ where: { permissionId: row.id } }));
      if (assigned > 0) throw new ConflictException();
      await tx.permission.update({
        where: { id: row.id },
        data: { status: "deleted", deletedAt: this.clock.nowDate() },
      });
    });
    await this.record(caller, "permissions.delete", `permission:${row.id}`);
  }

  // ------------------------------------------------------------------ roles

  private async keysOf(roleIds: readonly string[]): Promise<Map<string, string[]>> {
    const out = new Map<string, string[]>(roleIds.map((id) => [id, []]));
    if (roleIds.length === 0) return out;
    const links = await this.prisma.rolePermission.findMany({
      where: { roleId: { in: [...roleIds] } },
    });
    const catalogue = await this.prisma.permission.findMany({
      where: { id: { in: [...new Set(links.map((l) => l.permissionId))] } },
    });
    const byId = new Map(catalogue.map((p) => [p.id, p.key]));
    for (const l of links) {
      const key = byId.get(l.permissionId);
      if (key !== undefined) out.get(l.roleId)?.push(key);
    }
    return out;
  }

  private async roleView(role: Role): Promise<RoleView> {
    const keys = (await this.keysOf([role.id])).get(role.id) ?? [];
    return this.toRoleView(role, keys, await this.attributes.forEntity(role.tenantId, "role"));
  }

  private toRoleView(role: Role, keys: readonly string[], attrs: EntityAttributes): RoleView {
    return {
      id: role.publicId,
      name: role.name,
      description: role.description,
      system: role.system,
      privileged: role.privileged,
      status: role.status,
      deletedAt: role.deletedAt?.toISOString() ?? null,
      permissions: [...keys].sort(),
      attributes: attrs.view(role.attributes),
    };
  }

  private async findRole(tenantId: string, publicId: string, withDeleted = false): Promise<Role> {
    const role = await this.prisma.role.findFirst({
      where: {
        tenantId,
        publicId: publicId.slice(0, 64),
        ...(withDeleted ? {} : { deletedAt: null }),
      },
    });
    return role ?? notFound();
  }

  /** Anti-escalada: el llamador debe tener todo lo que concede. */
  private async assertCanGrant(caller: AdminPrincipal, keys: readonly string[]): Promise<void> {
    const held = await this.authz.grantedKeys(caller.userId, caller.tenantId, {
      tenantPublicId: caller.tenantPublicId,
      subjectPublicId: caller.userPublicId,
      ip: caller.ip,
    });
    if (!allPermissionsGranted(held, keys)) throw new ForbiddenException();
  }

  private async resolvePermissions(keys: readonly string[]): Promise<Permission[]> {
    const unique = [...new Set(keys)];
    // 422 con razones cerradas: el formato inválido no se repite (puede traer cualquier cosa); un
    // permiso bien formado pero fuera del catálogo se nombra (alfabeto acotado por la validación).
    if (!unique.every(isValidPermissionKey)) {
      throw new PolicyViolationException("ROLE_PERMISSION_INVALID", ["permission.format"]);
    }
    const rows =
      unique.length === 0
        ? []
        : await this.prisma.permission.findMany({
            where: { key: { in: unique }, deletedAt: null },
          });
    if (rows.length !== unique.length) {
      const found = new Set(rows.map((r) => r.key));
      const reasons = unique
        .filter((k) => !found.has(k))
        .slice(0, 10)
        .map((k) => `permission.unknown:${k}`.slice(0, 80));
      throw new PolicyViolationException("ROLE_PERMISSION_INVALID", reasons);
    }
    return rows;
  }

  async listRoles(tenantId: string, opts: ListOptions): Promise<Page<RoleView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.role.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const keys = await this.keysOf(rows.slice(0, limit).map((r) => r.id));
    const attrs = await this.attributes.forEntity(tenantId, "role");
    return toPage(rows, limit, (r) => this.toRoleView(r, keys.get(r.id) ?? [], attrs));
  }

  async getRole(tenantId: string, publicId: string, withDeleted = false): Promise<RoleView> {
    return this.roleView(await this.findRole(tenantId, publicId, withDeleted));
  }

  async createRole(
    caller: AdminPrincipal,
    input: {
      name: string;
      description?: string | undefined;
      privileged?: boolean | undefined;
      permissions?: readonly string[] | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<RoleView> {
    const attrs = await this.attributes.forEntity(caller.tenantId, "role");
    const initial = attrs.initial(input.attributes, "admin");
    const perms = await this.resolvePermissions(input.permissions ?? []);
    await this.assertCanGrant(
      caller,
      perms.map((p) => p.key),
    );
    try {
      const role = await this.prisma.$transaction(async (tx) => {
        const created = await tx.role.create({
          data: {
            tenantId: caller.tenantId,
            name: input.name,
            description: input.description ?? null,
            privileged: input.privileged === true,
            attributes: toJson(initial),
          },
        });
        for (const p of perms) {
          await tx.rolePermission.create({ data: { roleId: created.id, permissionId: p.id } });
        }
        await this.emitRoleChanged(tx, caller.tenantId, created, "created");
        return created;
      });
      await this.record(caller, "roles.create", `role:${role.publicId}`);
      return this.toRoleView(
        role,
        perms.map((p) => p.key),
        attrs,
      );
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async updateRole(
    caller: AdminPrincipal,
    publicId: string,
    input: {
      name?: string | undefined;
      description?: string | undefined;
      privileged?: boolean | undefined;
      status?: "active" | "disabled" | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<RoleView> {
    const role = await this.findRole(caller.tenantId, publicId);
    if (role.system) throw new ConflictException();
    const nextAttributes =
      input.attributes === undefined
        ? undefined
        : (await this.attributes.forEntity(caller.tenantId, "role")).apply(
            role.attributes,
            input.attributes,
            "admin",
            "update",
          );
    try {
      const updated = await this.prisma.$transaction(async (tx) => {
        const row = await tx.role.update({
          where: { id: role.id },
          data: {
            ...(input.name === undefined ? {} : { name: input.name }),
            ...(input.description === undefined ? {} : { description: input.description }),
            ...(input.privileged === undefined ? {} : { privileged: input.privileged }),
            ...(input.status === undefined ? {} : { status: input.status }),
            ...(nextAttributes === undefined ? {} : { attributes: toJson(nextAttributes) }),
          },
        });
        await this.emitRoleChanged(tx, caller.tenantId, row, "updated");
        return row;
      });
      await this.record(caller, "roles.update", `role:${updated.publicId}`);
      return await this.roleView(updated);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async setRolePermissions(
    caller: AdminPrincipal,
    publicId: string,
    keys: readonly string[],
  ): Promise<RoleView> {
    const role = await this.findRole(caller.tenantId, publicId);
    if (role.system) throw new ConflictException();
    const perms = await this.resolvePermissions(keys);
    await this.assertCanGrant(
      caller,
      perms.map((p) => p.key),
    );
    await this.prisma.$transaction(async (tx) => {
      await tx.rolePermission.deleteMany({ where: { roleId: role.id } });
      for (const p of perms) {
        await tx.rolePermission.create({ data: { roleId: role.id, permissionId: p.id } });
      }
      await this.emitRoleChanged(tx, caller.tenantId, role, "updated");
    });
    await this.record(caller, "roles.permissions", `role:${role.publicId}`);
    return this.toRoleView(
      role,
      perms.map((p) => p.key),
      await this.attributes.forEntity(caller.tenantId, "role"),
    );
  }

  async deleteRole(caller: AdminPrincipal, publicId: string): Promise<void> {
    const role = await this.findRole(caller.tenantId, publicId);
    if (role.system) throw new ConflictException();
    // Borrado lógico: las asignaciones y los permisos del rol son vínculos y se borran físicamente
    // (el trigger de auditoría los registra); restaurar el rol no los repone.
    await this.prisma.$transaction(async (tx) => {
      await tx.userRole.deleteMany({ where: { roleId: role.id } });
      await tx.rolePermission.deleteMany({ where: { roleId: role.id } });
      await tx.role.update({
        where: { id: role.id },
        data: { status: "deleted", deletedAt: this.clock.nowDate() },
      });
      await this.emitRoleChanged(tx, caller.tenantId, role, "deleted");
    });
    await this.record(caller, "roles.delete", `role:${role.publicId}`);
  }

  /** Restaura un rol borrado (activo, sin asignaciones). 409 si no estaba borrado o el nombre se reusó. */
  async restoreRole(caller: AdminPrincipal, publicId: string): Promise<RoleView> {
    const role = await this.findRole(caller.tenantId, publicId, true);
    if (role.deletedAt === null) throw new ConflictException();
    try {
      const restored = await this.prisma.$transaction(async (tx) => {
        const row = await tx.role.update({
          where: { id: role.id },
          data: { status: "active", deletedAt: null },
        });
        await this.emitRoleChanged(tx, caller.tenantId, row, "restored");
        return row;
      });
      await this.record(caller, "roles.restore", `role:${restored.publicId}`);
      return await this.roleView(restored);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  // ------------------------------------------------------------------ asignaciones

  /** Usuario miembro del tenant (de origen o invitado por membresía), no borrado. */
  private async findMember(tenantId: string, publicId: string) {
    const user = await this.prisma.user.findFirst({
      where: { publicId: publicId.slice(0, 64), deletedAt: null },
    });
    const member =
      user === null
        ? null
        : await this.prisma.tenantMembership.findFirst({ where: { tenantId, userId: user.id } });
    return user === null || member === null ? notFound() : user;
  }

  private futureDate(iso: string | undefined): Date | null {
    if (iso === undefined) return null;
    const date = new Date(iso);
    if (Number.isNaN(date.getTime()) || date.getTime() <= this.clock.nowDate().getTime()) {
      throw new BadRequestException();
    }
    return date;
  }

  async assignRole(
    caller: AdminPrincipal,
    userPublicId: string,
    rolePublicId: string,
    expiresAt: string | undefined,
  ): Promise<ChangeResult> {
    const user = await this.findMember(caller.tenantId, userPublicId);
    const role = await this.findRole(caller.tenantId, rolePublicId);
    const expiry = this.futureDate(expiresAt);
    await this.assertCanGrant(caller, (await this.keysOf([role.id])).get(role.id) ?? []);
    const tenant = await this.prisma.tenant.findFirst({ where: { id: caller.tenantId } });
    if (role.privileged && this.makerChecker.requires(tenant, "role.assign")) {
      const payload: MakerPayload = {
        tenantId: caller.tenantId,
        userId: user.id,
        roleId: role.id,
        ...(expiry === null ? {} : { expiresAt: expiry.toISOString() }),
      };
      const { id } = await this.makerChecker.submit(
        caller.tenantId,
        caller,
        "role.assign",
        payload,
      );
      return { status: "pending", requestId: id };
    }
    await this.upsertUserRole(caller.tenantId, user.id, role.id, expiry, caller.userPublicId);
    await this.record(caller, "roles.assign", `user:${user.publicId}`);
    return { status: "applied" };
  }

  private async upsertUserRole(
    tenantId: string,
    userId: string,
    roleId: string,
    expiresAt: Date | null,
    assignedBy: string,
  ): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.userRole.upsert({
        where: { userId_roleId: { userId, roleId } },
        create: { userId, roleId, tenantId, expiresAt, assignedBy: `user:${assignedBy}` },
        update: { expiresAt, assignedBy: `user:${assignedBy}` },
      });
      await this.emitRolesChanged(tx, tenantId, userId, roleId, "assigned");
    });
  }

  /**
   * Evento `role.changed` (21a) en la misma transacción que el cambio. `permissions` es la lista
   * RESULTANTE leída dentro de la transacción (vacía si el rol se borró); sin datos de usuarios.
   * Público porque el MFA por rol vive en `settings.mfa.roles` del tenant y lo emite también ese camino.
   */
  async emitRoleChanged(
    tx: Prisma.TransactionClient,
    tenantId: string,
    role: Pick<Role, "id" | "publicId" | "name"> & { readonly attributes?: unknown },
    change: "created" | "updated" | "deleted" | "restored",
  ): Promise<void> {
    const keys: string[] = [];
    if (change !== "deleted") {
      const links = await tx.rolePermission.findMany({ where: { roleId: role.id } });
      const perms =
        links.length === 0
          ? []
          : await tx.permission.findMany({
              where: { id: { in: links.map((l) => l.permissionId) } },
            });
      keys.push(...perms.map((p) => p.key));
    }
    await this.events.emit(tx, {
      tenantId,
      type: "role.changed",
      data: {
        id: role.publicId,
        name: role.name,
        change,
        permissions: keys.sort(),
        attributes:
          role.attributes === undefined
            ? {}
            : (await this.attributes.forEntity(tenantId, "role")).view(role.attributes),
        at: this.clock.nowDate().toISOString(),
      },
    });
  }

  /** Evento `user.roles_changed` en la misma transacción que el cambio de la asignación. */
  private async emitRolesChanged(
    tx: Prisma.TransactionClient,
    tenantId: string,
    userId: string,
    roleId: string,
    change: "assigned" | "unassigned",
  ): Promise<void> {
    const user = await tx.user.findFirst({ where: { id: userId } });
    const role = await tx.role.findFirst({ where: { id: roleId } });
    if (user === null || role === null) return;
    await this.events.emit(tx, {
      tenantId,
      type: "user.roles_changed",
      subject: user.publicId,
      data: { id: user.publicId, change, roleId: role.publicId, roleName: role.name },
    });
  }

  /** Ejecutor del maker-checker: revalida y aplica (el rol/usuario pudieron cambiar mientras tanto). */
  private async applyRoleAssignment(p: MakerPayload, makerPublicId: string): Promise<void> {
    const { tenantId, userId, roleId } = p;
    if (tenantId === undefined || userId === undefined || roleId === undefined)
      throw new ConflictException();
    const role = await this.prisma.role.findFirst({ where: { id: roleId, tenantId } });
    const member = await this.prisma.tenantMembership.findFirst({ where: { tenantId, userId } });
    if (role === null || member === null) throw new ConflictException();
    await this.upsertUserRole(
      tenantId,
      userId,
      roleId,
      p.expiresAt === undefined ? null : new Date(p.expiresAt),
      makerPublicId,
    );
  }

  async unassignRole(
    caller: AdminPrincipal,
    userPublicId: string,
    rolePublicId: string,
  ): Promise<void> {
    const user = await this.findMember(caller.tenantId, userPublicId);
    const role = await this.findRole(caller.tenantId, rolePublicId);
    const removed = await this.prisma.$transaction(async (tx) => {
      const res = await tx.userRole.deleteMany({
        where: { userId: user.id, roleId: role.id, tenantId: caller.tenantId },
      });
      if (res.count > 0) {
        await this.emitRolesChanged(tx, caller.tenantId, user.id, role.id, "unassigned");
      }
      return res;
    });
    if (removed.count === 0) return notFound();
    await this.record(caller, "roles.unassign", `user:${user.publicId}`);
  }

  async grantPermission(
    caller: AdminPrincipal,
    userPublicId: string,
    input: {
      permission: string;
      conditions?: Record<string, unknown> | undefined;
      expiresAt?: string | undefined;
    },
  ): Promise<ChangeResult> {
    const user = await this.findMember(caller.tenantId, userPublicId);
    const [perm] = await this.resolvePermissions([input.permission]);
    if (perm === undefined) return notFound();
    const expiry = this.futureDate(input.expiresAt);
    // Condiciones ABAC: solo claves conocidas y tipos válidos (se prueba con un contexto vacío).
    if (input.conditions !== undefined && !this.policy.isValid(input.conditions)) {
      throw new BadRequestException();
    }
    await this.assertCanGrant(caller, [perm.key]);
    const tenant = await this.prisma.tenant.findFirst({ where: { id: caller.tenantId } });
    if (this.makerChecker.requires(tenant, "permission.grant")) {
      const payload: MakerPayload = {
        tenantId: caller.tenantId,
        userId: user.id,
        permissionId: perm.id,
        ...(input.conditions === undefined ? {} : { conditions: JSON.stringify(input.conditions) }),
        ...(expiry === null ? {} : { expiresAt: expiry.toISOString() }),
      };
      const { id } = await this.makerChecker.submit(
        caller.tenantId,
        caller,
        "permission.grant",
        payload,
      );
      return { status: "pending", requestId: id };
    }
    await this.upsertUserPermission(
      caller.tenantId,
      user.id,
      perm.id,
      input.conditions ?? null,
      expiry,
      caller.userPublicId,
    );
    await this.record(caller, "permissions.grant", `user:${user.publicId}`);
    return { status: "applied" };
  }

  private async upsertUserPermission(
    tenantId: string,
    userId: string,
    permissionId: string,
    conditions: Record<string, unknown> | null,
    expiresAt: Date | null,
    assignedBy: string,
  ): Promise<void> {
    if (conditions !== null && !this.policy.isValid(conditions)) throw new BadRequestException();
    const base = { expiresAt, assignedBy: `user:${assignedBy}` };
    await this.prisma.userPermission.upsert({
      where: { userId_permissionId: { userId, permissionId } },
      create: {
        userId,
        permissionId,
        tenantId,
        ...base,
        ...(conditions === null ? {} : { conditions }),
      },
      update: { ...base, conditions: conditions ?? Prisma.DbNull },
    });
  }

  private async applyPermissionGrant(p: MakerPayload, makerPublicId: string): Promise<void> {
    const { tenantId, userId, permissionId } = p;
    if (tenantId === undefined || userId === undefined || permissionId === undefined)
      throw new ConflictException();
    const member = await this.prisma.tenantMembership.findFirst({ where: { tenantId, userId } });
    const perm = await this.prisma.permission.findFirst({ where: { id: permissionId } });
    if (member === null || perm === null) throw new ConflictException();
    const conditions =
      p.conditions === undefined ? null : (JSON.parse(p.conditions) as Record<string, unknown>);
    await this.upsertUserPermission(
      tenantId,
      userId,
      permissionId,
      conditions,
      p.expiresAt === undefined ? null : new Date(p.expiresAt),
      makerPublicId,
    );
  }

  async revokePermission(
    caller: AdminPrincipal,
    userPublicId: string,
    permissionId: string,
  ): Promise<void> {
    const user = await this.findMember(caller.tenantId, userPublicId);
    const removed = await this.prisma.userPermission.deleteMany({
      where: {
        userId: user.id,
        permissionId: permissionId.slice(0, 64),
        tenantId: caller.tenantId,
      },
    });
    if (removed.count === 0) return notFound();
    await this.record(caller, "permissions.revoke", `user:${user.publicId}`);
  }
}
