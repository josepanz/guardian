// Coincidencia de permisos y scopes `recurso:acción` con comodín `recurso:*`. Patrón: funciones
// puras compartidas por auth-server y adapters. `users:*` cubre `users:read`, nunca `roles:read` ni
// un comodín total (no existe `*`). Formato inválido nunca coincide (fallo cerrado).
const KEY = /^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*|\*)$/;

export function isValidPermissionKey(key: string): boolean {
  return KEY.test(key);
}

/** `true` si `granted` cubre `required` (igualdad exacta o `recurso:*` del mismo recurso). */
export function permissionMatches(granted: string, required: string): boolean {
  if (!KEY.test(granted) || !KEY.test(required) || required.endsWith(":*")) {
    return granted === required && KEY.test(granted);
  }
  if (granted === required) return true;
  const colon = granted.indexOf(":");
  return (
    granted.slice(colon + 1) === "*" &&
    granted.slice(0, colon) === required.slice(0, required.indexOf(":"))
  );
}

/** Todos los requeridos deben estar cubiertos por algún permiso concedido. */
export function allPermissionsGranted(
  granted: readonly string[],
  required: readonly string[],
): boolean {
  return required.every((r) => granted.some((g) => permissionMatches(g, r)));
}

/** Alguno de los requeridos está cubierto. */
export function anyPermissionGranted(
  granted: readonly string[],
  required: readonly string[],
): boolean {
  return required.some((r) => granted.some((g) => permissionMatches(g, r)));
}

/** `true` si `granted` (lista de scopes concedidos) cubre `required`. */
export function scopeCovers(granted: readonly string[], required: string): boolean {
  return granted.some((g) => permissionMatches(g, required));
}
