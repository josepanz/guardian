// Membresías de tenant. Patrón: servicio de aplicación. La membresía es lo que habilita a un
// usuario (incluso de otro tenant) a ser administrado o a administrar un tenant: sin ella el
// tenant "no existe" para esa persona. Para sumar a alguien de otro tenant, el llamador también
// debe pertenecer al tenant de origen de esa persona (no se enumeran usuarios ajenos: 404).
// Quitar una membresía limpia además las asignaciones de roles y permisos de ese tenant.
import { ConflictException, Injectable } from "@nestjs/common";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
import { ClockService } from "../../core/crypto/clock.service";
import { AuditService } from "../audit/audit.service";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { decodeCursor, notFound, pageLimit, toPage, type Page } from "./admin-support";

export interface MembershipView {
  readonly userId: string;
  readonly email: string;
  readonly displayName: string | null;
  /** `true` si el usuario pertenece (de origen) a este tenant. */
  readonly home: boolean;
  /** Atributos extensibles de la membresía (entidad `membership`, oleada 22). */
  readonly attributes: AttributeMap;
}

@Injectable()
export class AdminMembershipsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly events: WebhookEventsService,
    private readonly attributes: AttributesService,
    private readonly clock: ClockService,
  ) {}

  private record(caller: AdminPrincipal, action: string, userPublicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: `admin.memberships.${action}`,
      resource: `user:${userPublicId}`,
      outcome: "success",
    });
  }

  async list(
    tenantId: string,
    opts: { limit?: number | undefined; cursor?: string | undefined },
  ): Promise<Page<MembershipView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const memberships = await this.prisma.tenantMembership.findMany({ where: { tenantId } });
    const attrs = await this.attributes.forEntity(tenantId, "membership");
    const byUser = new Map(memberships.map((m) => [m.userId, m.attributes]));
    const users = await this.prisma.user.findMany({
      where: {
        id: { in: memberships.map((m) => m.userId) },
        deletedAt: null,
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(users, limit, (u) => ({
      userId: u.publicId,
      email: u.email,
      displayName: u.displayName,
      home: u.tenantId === tenantId,
      attributes: attrs.view(byUser.get(u.id)),
    }));
  }

  /** Cambio de membresía (oleada 22): evento `membership.changed` en la misma transacción. */
  private async emitChanged(
    tx: Parameters<Parameters<PrismaService["$transaction"]>[0]>[0],
    tenantId: string,
    userPublicId: string,
    change: "added" | "removed" | "updated",
    attributes: AttributeMap,
  ): Promise<void> {
    await this.events.emit(tx, {
      tenantId,
      type: "membership.changed",
      subject: userPublicId,
      data: { userId: userPublicId, change, attributes, at: this.clock.nowDate().toISOString() },
    });
  }

  /** Usuario visible para el llamador (de este tenant o compartido por su tenant de origen). */
  private async memberOf(caller: AdminPrincipal, userPublicId: string) {
    const user = await this.prisma.user.findFirst({
      where: { publicId: userPublicId.slice(0, 64), deletedAt: null },
    });
    const member =
      user === null
        ? null
        : await this.prisma.tenantMembership.findFirst({
            where: { tenantId: caller.tenantId, userId: user.id },
          });
    if (user === null || member === null) return notFound();
    return { user, member };
  }

  /** Cambia los atributos de una membresía existente (parche; `null` borra un campo). */
  async updateAttributes(
    caller: AdminPrincipal,
    userPublicId: string,
    patch: Record<string, unknown>,
  ): Promise<MembershipView> {
    const { user, member } = await this.memberOf(caller, userPublicId);
    const attrs = await this.attributes.forEntity(caller.tenantId, "membership");
    const next = attrs.apply(member.attributes, patch, "admin", "update");
    await this.prisma.$transaction(async (tx) => {
      await tx.tenantMembership.update({
        where: { tenantId_userId: { tenantId: caller.tenantId, userId: user.id } },
        data: { attributes: toJson(next) },
      });
      await this.emitChanged(tx, caller.tenantId, user.publicId, "updated", next);
    });
    await this.record(caller, "update", user.publicId);
    return {
      userId: user.publicId,
      email: user.email,
      displayName: user.displayName,
      home: user.tenantId === caller.tenantId,
      attributes: next,
    };
  }

  /** Alta idempotente (con `attributes`, también fija los atributos de una membresía existente). */
  async add(
    caller: AdminPrincipal,
    userPublicId: string,
    attributes?: Record<string, unknown>,
  ): Promise<void> {
    const user = await this.prisma.user.findFirst({
      where: { publicId: userPublicId.slice(0, 64), deletedAt: null },
    });
    if (user === null) return notFound();
    if (user.tenantId !== caller.tenantId) {
      const shared = await this.prisma.tenantMembership.findFirst({
        where: { tenantId: user.tenantId, userId: caller.userId },
      });
      if (shared === null) return notFound();
    }
    const existing = await this.prisma.tenantMembership.findFirst({
      where: { tenantId: caller.tenantId, userId: user.id },
    });
    const attrs = await this.attributes.forEntity(caller.tenantId, "membership");
    if (existing !== null) {
      if (attributes === undefined) return;
      await this.updateAttributes(caller, userPublicId, attributes);
      return;
    }
    const initial = attrs.initial(attributes, "admin");
    await this.prisma.$transaction(async (tx) => {
      await tx.tenantMembership.create({
        data: { tenantId: caller.tenantId, userId: user.id, attributes: toJson(initial) },
      });
      await this.emitChanged(tx, caller.tenantId, user.publicId, "added", initial);
    });
    await this.record(caller, "add", user.publicId);
  }

  async remove(caller: AdminPrincipal, userPublicId: string): Promise<void> {
    const user = await this.prisma.user.findFirst({
      where: { publicId: userPublicId.slice(0, 64), deletedAt: null },
    });
    const member =
      user === null
        ? null
        : await this.prisma.tenantMembership.findFirst({
            where: { tenantId: caller.tenantId, userId: user.id },
          });
    if (user === null || member === null) return notFound();
    if (user.id === caller.userId) throw new ConflictException(); // nadie se quita a sí mismo
    await this.prisma.$transaction(async (tx) => {
      const roles = await tx.userRole.deleteMany({
        where: { userId: user.id, tenantId: caller.tenantId },
      });
      if (roles.count > 0) {
        await this.events.emit(tx, {
          tenantId: caller.tenantId,
          type: "user.roles_changed",
          subject: user.publicId,
          data: { id: user.publicId, change: "all_removed", roleId: null, roleName: null },
        });
      }
      await tx.userPermission.deleteMany({ where: { userId: user.id, tenantId: caller.tenantId } });
      await tx.tenantMembership.deleteMany({
        where: { tenantId: caller.tenantId, userId: user.id },
      });
      await this.emitChanged(tx, caller.tenantId, user.publicId, "removed", {});
    });
    await this.record(caller, "remove", user.publicId);
  }
}
