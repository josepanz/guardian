// Membresías de tenant. Patrón: servicio de aplicación. La membresía es lo que habilita a un
// usuario (incluso de otro tenant) a ser administrado o a administrar un tenant: sin ella el
// tenant "no existe" para esa persona. Para sumar a alguien de otro tenant, el llamador también
// debe pertenecer al tenant de origen de esa persona (no se enumeran usuarios ajenos: 404).
// Quitar una membresía limpia además las asignaciones de roles y permisos de ese tenant.
import { ConflictException, Injectable } from "@nestjs/common";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { decodeCursor, notFound, pageLimit, toPage, type Page } from "./admin-support";

export interface MembershipView {
  readonly userId: string;
  readonly email: string;
  readonly displayName: string | null;
  /** `true` si el usuario pertenece (de origen) a este tenant. */
  readonly home: boolean;
}

@Injectable()
export class AdminMembershipsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly events: WebhookEventsService,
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
    }));
  }

  /** Alta idempotente. */
  async add(caller: AdminPrincipal, userPublicId: string): Promise<void> {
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
    if (existing !== null) return;
    await this.prisma.tenantMembership.create({
      data: { tenantId: caller.tenantId, userId: user.id },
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
    });
    await this.record(caller, "remove", user.publicId);
  }
}
