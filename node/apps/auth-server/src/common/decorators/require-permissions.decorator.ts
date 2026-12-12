// Permisos exigidos por una ruta de administración (`recurso:acción`). Patrón: metadata declarativa;
// el guard que la hace cumplir llega con la API de administración (deny por defecto).
import { SetMetadata } from "@nestjs/common";

export const REQUIRED_PERMISSIONS_KEY = "guardian:requiredPermissions";
export const RequirePermissions = (
  ...permissions: readonly [string, ...string[]]
): MethodDecorator & ClassDecorator => SetMetadata(REQUIRED_PERMISSIONS_KEY, permissions);
