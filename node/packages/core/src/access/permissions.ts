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

// Permisos de RECURSO (oleada 18b): los define el integrador en el catálogo de su API y viajan en el
// claim `permissions` de un token cuyo `aud` es ese recurso. Gramática más amplia que la de arriba:
// 1 a 4 segmentos `[a-z0-9_-]`, comodín `*` solo como último segmento entero. `orders:*` cubre
// `orders:read` y `orders:items:read` (prefijo), nunca `ordersx:read`. Formato inválido nunca coincide.
const RESOURCE_KEY = /^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$/;

export function isValidResourcePermissionKey(key: string): boolean {
  if (!RESOURCE_KEY.test(key)) return false;
  const parts = key.split(":");
  const last = parts.at(-1) ?? "";
  return parts.slice(0, -1).every((p) => !p.includes("*")) && (last === "*" || !last.includes("*"));
}

/** `true` si `granted` cubre `required` (igualdad exacta o comodín final por prefijo de segmentos). */
export function resourcePermissionMatches(granted: string, required: string): boolean {
  if (!isValidResourcePermissionKey(granted) || !isValidResourcePermissionKey(required)) {
    return false;
  }
  if (granted === required) return true;
  if (!granted.endsWith(":*") || required.endsWith(":*")) return false;
  return required.startsWith(granted.slice(0, -1));
}

/** Todos los requeridos deben estar cubiertos por algún permiso de recurso concedido. */
export function allResourcePermissionsGranted(
  granted: readonly string[],
  required: readonly string[],
): boolean {
  return required.every((r) => granted.some((g) => resourcePermissionMatches(g, r)));
}

/** `true` si `granted` (lista de scopes concedidos) cubre `required`. */
export function scopeCovers(granted: readonly string[], required: string): boolean {
  return granted.some((g) => permissionMatches(g, required));
}
