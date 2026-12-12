// Autoservicio de cuenta (`/v1/me`). Patrón: decorator declarativo — la ruta actúa SIEMPRE sobre el
// usuario del token (no hay `:userId` en la ruta), así que no exige un permiso RBAC: el guard global
// solo autentica (audiencia propia `selfApi.audience`, cookie BFF con CSRF + Origin) y adjunta el
// `SelfPrincipal`. Es una declaración explícita para el test anti-BFLA, igual que `@Public()`.
import { SetMetadata } from "@nestjs/common";

export const SELF_SERVICE_KEY = "guardian:selfService";
export const SelfService = (): MethodDecorator & ClassDecorator =>
  SetMetadata(SELF_SERVICE_KEY, true);
