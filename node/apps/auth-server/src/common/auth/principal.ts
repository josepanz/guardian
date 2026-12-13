// Identidad autenticada de la API de administración. Patrón: value object de solo lectura que el
// guard de permisos adjunta a la request; los controladores lo reciben con `@CurrentAdmin()`.
import { createParamDecorator, type ExecutionContext } from "@nestjs/common";
import type { Request } from "express";

export interface AdminPrincipal {
  /** `User.id` interno (nunca se expone). */
  readonly userId: string;
  readonly userPublicId: string;
  /** Tenant de origen del usuario (claim `tid`). */
  readonly homeTenantId: string;
  /** Tenant sobre el que se evaluaron los permisos de esta request (ruta `:tenantId` o el propio). */
  readonly tenantId: string;
  readonly tenantPublicId: string;
  readonly sessionId: string | undefined;
  readonly ip: string | undefined;
  /** `acr` y `auth_time` del token: los usa el maker-checker para exigir step-up al aprobar. */
  readonly acr?: string | undefined;
  readonly authTime?: number | undefined;
}

export const PRINCIPAL_KEY = "guardianPrincipal";

export type PrincipalRequest = Request & { [PRINCIPAL_KEY]?: AdminPrincipal };

export const CurrentAdmin = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const principal = ctx.switchToHttp().getRequest<PrincipalRequest>()[PRINCIPAL_KEY];
  if (principal === undefined) throw new Error("PRINCIPAL_MISSING"); // el guard siempre lo fija
  return principal;
});
