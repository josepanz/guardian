// Coincidencia de permisos `recurso:acción` para la UI. Patrón: fachada sobre el subpath
// `@josepanz/guardian-core/access` (apto para navegador, sin `node:crypto`): la regla vive UNA sola
// vez en el core. Solo guía la UI: la autorización real SIEMPRE la decide el servidor.
import { anyPermissionGranted, permissionMatches } from "@josepanz/guardian-core/access";

export { permissionMatches };

/** `true` si alguno de los permisos concedidos cubre el requerido (comodín `recurso:*`). */
export const hasPermission = (granted: readonly string[], required: string): boolean =>
  anyPermissionGranted(granted, [required]);
