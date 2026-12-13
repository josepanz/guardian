// Visibilidad de lo borrado en los listados de administración. Patrón: servicio de política —
// `?includeDeleted=true` muestra también lo borrado lógicamente, pero solo a quien tiene el permiso
// de auditoría (`audit:read`) en el tenant; sin él, 403 (no se degrada en silencio a "sin borrados").
import { ForbiddenException, Injectable } from "@nestjs/common";
import type { AdminPrincipal } from "../../common/auth/principal";
import { AuthorizationService } from "../authz/authorization.service";

import type { ListOptions } from "./admin-support";

export const INCLUDE_DELETED_PERMISSION = "audit:read";

@Injectable()
export class AdminVisibilityService {
  constructor(private readonly authz: AuthorizationService) {}

  /** Opciones de listado a partir del query (pagina y, si corresponde, incluye lo borrado). */
  async options(
    caller: AdminPrincipal,
    q: {
      readonly limit?: number | undefined;
      readonly cursor?: string | undefined;
      readonly includeDeleted?: boolean | undefined;
    },
  ): Promise<ListOptions> {
    return {
      limit: q.limit,
      cursor: q.cursor,
      includeDeleted: await this.includeDeleted(caller, q.includeDeleted),
    };
  }

  /** Exige un permiso adicional dentro de una ruta ya autorizada (403 si falta; no se degrada). */
  async requirePermission(caller: AdminPrincipal, permission: string): Promise<void> {
    const allowed = await this.authz.hasPermissions(caller.userId, caller.tenantId, [permission], {
      tenantPublicId: caller.tenantPublicId,
      subjectPublicId: caller.userPublicId,
      ip: caller.ip,
    });
    if (!allowed) throw new ForbiddenException();
  }

  /** `true` solo si lo pidieron y están autorizados; `false` si no lo pidieron. */
  async includeDeleted(caller: AdminPrincipal, requested: boolean | undefined): Promise<boolean> {
    if (requested !== true) return false;
    const allowed = await this.authz.hasPermissions(
      caller.userId,
      caller.tenantId,
      [INCLUDE_DELETED_PERMISSION],
      {
        tenantPublicId: caller.tenantPublicId,
        subjectPublicId: caller.userPublicId,
        ip: caller.ip,
      },
    );
    if (!allowed) throw new ForbiddenException();
    return true;
  }
}
