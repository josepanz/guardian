// Identidad de las rutas de autoservicio. Patrón: value object de solo lectura que el guard de
// permisos adjunta a la request; los controladores lo reciben con `@CurrentUser()`.
import { createParamDecorator, type ExecutionContext } from "@nestjs/common";
import type { Request } from "express";

export interface SelfPrincipal {
  /** `User.id` interno (nunca se expone). */
  readonly userId: string;
  readonly userPublicId: string;
  readonly tenantId: string;
  readonly tenantPublicId: string;
  /** `sid` de la sesión del token (la "sesión actual"). */
  readonly sessionId: string;
  readonly acr: string | undefined;
  /** `auth_time` del token (epoch en segundos). */
  readonly authTime: number | undefined;
  readonly ip: string | undefined;
}

export const SELF_PRINCIPAL_KEY = "guardianSelfPrincipal";

export type SelfRequest = Request & { [SELF_PRINCIPAL_KEY]?: SelfPrincipal };

export const CurrentUser = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const principal = ctx.switchToHttp().getRequest<SelfRequest>()[SELF_PRINCIPAL_KEY];
  if (principal === undefined) throw new Error("SELF_PRINCIPAL_MISSING"); // el guard siempre lo fija
  return principal;
});
