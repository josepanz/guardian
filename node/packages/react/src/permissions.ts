// Coincidencia de permisos `recurso:acción` con comodín `recurso:*` (misma regla que el core; se
// duplica porque el core usa `node:crypto` y no se puede empaquetar para el navegador). Solo guía
// la UI: la autorización real SIEMPRE la decide el servidor.
const KEY = /^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*|\*)$/;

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

export const hasPermission = (granted: readonly string[], required: string): boolean =>
  granted.some((g) => permissionMatches(g, required));
