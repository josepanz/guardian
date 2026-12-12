// Coincidencia de permisos `recurso:acción` con comodín `recurso:*`. La lógica vive en el core
// (compartida con los adapters de consumo); acá solo se reexporta para el resto del server.
export {
  allPermissionsGranted,
  isValidPermissionKey,
  permissionMatches,
} from "@josepanz/guardian-core";
