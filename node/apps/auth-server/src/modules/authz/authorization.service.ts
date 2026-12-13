// Autorización RBAC + ABAC. Patrón: servicio de dominio — los permisos efectivos de un usuario en
// un tenant son la unión de (a) los permisos de sus roles (asignaciones no vencidas) y (b) sus
// permisos directos no vencidos, estos últimos con condiciones ABAC que evalúa `PolicyEvaluator`.
// Las asignaciones son por tenant: un rol o permiso concedido en el tenant A no vale en el B.
// Consultas por lote (sin N+1): roles -> permisos de rol -> catálogo, todo con `in`.
import { Injectable } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { allPermissionsGranted } from "./permission-matcher";
import { PolicyEvaluator, type PolicyContext } from "./policy-evaluator";

@Injectable()
export class AuthorizationService {
  private readonly policy = new PolicyEvaluator();

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  private live(expiresAt: Date | null): boolean {
    return expiresAt === null || expiresAt.getTime() > this.clock.nowDate().getTime();
  }

  /** Claves de permiso concedidas a `userId` en `tenantId` para este contexto. */
  async grantedKeys(userId: string, tenantId: string, ctx: PolicyContext): Promise<string[]> {
    const assignments = (
      await this.prisma.userRole.findMany({ where: { userId, tenantId } })
    ).filter((a) => this.live(a.expiresAt));
    // Un rol deshabilitado o borrado no concede nada (aunque quedara alguna asignación).
    const liveRoles =
      assignments.length === 0
        ? []
        : await this.prisma.role.findMany({
            where: {
              id: { in: assignments.map((a) => a.roleId) },
              status: "active",
              deletedAt: null,
            },
          });
    const roleIds = liveRoles.map((r) => r.id);
    const rolePerms =
      roleIds.length === 0
        ? []
        : await this.prisma.rolePermission.findMany({ where: { roleId: { in: roleIds } } });
    const direct = (
      await this.prisma.userPermission.findMany({ where: { userId, tenantId } })
    ).filter((d) => this.live(d.expiresAt) && this.policy.allows(d.conditions, ctx));
    const permissionIds = [
      ...new Set([...rolePerms.map((r) => r.permissionId), ...direct.map((d) => d.permissionId)]),
    ];
    if (permissionIds.length === 0) return [];
    const catalogue = await this.prisma.permission.findMany({
      where: { id: { in: permissionIds }, status: "active", deletedAt: null },
    });
    return catalogue.map((p) => p.key);
  }

  async hasPermissions(
    userId: string,
    tenantId: string,
    required: readonly string[],
    ctx: PolicyContext,
  ): Promise<boolean> {
    return allPermissionsGranted(await this.grantedKeys(userId, tenantId, ctx), required);
  }
}
