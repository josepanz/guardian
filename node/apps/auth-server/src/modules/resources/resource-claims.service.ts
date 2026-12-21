// Claim `permissions` del access token (oleada 18b). Patrón: servicio de consulta, de solo lectura,
// que decide qué permisos de UN recurso lleva el token. Reglas (fallan cerradas):
//  - solo cuentan recursos registrados y vivos del MISMO tenant del cliente: una audiencia sin
//    recurso registrado emite el token como siempre (sin claim);
//  - si `aud` nombra más de un recurso registrado, no se emite `permissions` (nunca se mezclan
//    permisos de dos APIs: el cliente debe pedir un solo `resource`);
//  - usuario: permisos de sus roles vigentes (no vencidos, activos, no borrados) ∩ catálogo del recurso;
//  - M2M (`sub` = client_id): scopes del cliente ∩ catálogo (el cliente ya los tiene acotados).
import { Injectable } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { tokenPermissions } from "./resource-rules";

export interface ResourceClaimInput {
  readonly tenantId: string;
  /** `aud` del access token (puede incluir el issuer por `openid`). */
  readonly audience: readonly string[];
  /** `sub` del token: `publicId` de usuario, o el `client_id` en M2M. */
  readonly subject: string;
  readonly clientId: string;
  readonly scope: string;
}

@Injectable()
export class ResourceClaimsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  /** `undefined` = el token no lleva el claim (sin recurso registrado o audiencia ambigua). */
  async permissionsFor(i: ResourceClaimInput): Promise<string[] | undefined> {
    if (i.audience.length === 0) return undefined;
    const resources = await this.prisma.resourceServer.findMany({
      where: {
        tenantId: i.tenantId,
        identifier: { in: [...i.audience] },
        deletedAt: null,
        status: "active",
      },
    });
    const [resource] = resources;
    if (resources.length !== 1 || resource === undefined) return undefined;
    const catalog = await this.prisma.resourcePermission.findMany({
      where: { resourceId: resource.id, deletedAt: null },
    });
    if (catalog.length === 0) return [];
    const byId = new Map(catalog.map((p) => [p.id, p.key]));
    const keys = [...byId.values()];
    // Primero el usuario: si `sub` es un usuario del tenant, mandan SUS roles aunque el identificador
    // coincidiera con un `client_id` (nunca se le dan los permisos por scopes de la rama M2M).
    const granted = await this.grantedKeys(i.tenantId, i.subject, byId);
    if (granted !== undefined) return tokenPermissions({ catalog: keys, granted, scope: i.scope });
    if (i.subject === i.clientId) {
      return tokenPermissions({ catalog: keys, granted: undefined, scope: i.scope });
    }
    return [];
  }

  private async grantedKeys(
    tenantId: string,
    subject: string,
    catalog: ReadonlyMap<string, string>,
  ): Promise<string[] | undefined> {
    const user = await this.prisma.user.findFirst({
      where: { publicId: subject, tenantId, deletedAt: null },
    });
    if (user === null) return undefined;
    const now = this.clock.nowDate().getTime();
    const userRoles = await this.prisma.userRole.findMany({ where: { userId: user.id, tenantId } });
    const roleIds = userRoles
      .filter((r) => r.expiresAt === null || r.expiresAt.getTime() > now)
      .map((r) => r.roleId);
    if (roleIds.length === 0) return [];
    const roles = await this.prisma.role.findMany({
      where: { id: { in: roleIds }, tenantId, deletedAt: null, status: "active" },
    });
    if (roles.length === 0) return [];
    const grants = await this.prisma.roleResourcePermission.findMany({
      where: { tenantId, roleId: { in: roles.map((r) => r.id) } },
    });
    return grants.flatMap((g) => {
      const key = catalog.get(g.resourcePermissionId);
      return key === undefined ? [] : [key];
    });
  }
}
