// Coincidencia de permisos `recurso:acción` con comodín `recurso:*`. Patrón: función pura — un
// permiso concedido `users:*` cubre `users:read`, pero nunca `roles:read` ni el comodín total:
// no existe `*` ni `*:*`. Formato inválido nunca coincide (fallo cerrado).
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
