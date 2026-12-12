// Identidad autenticada de la request. Patrón: WeakMap (sin tocar el tipo de `Request`) más una
// propiedad no enumerable `req.principal` de conveniencia.
import type { Principal } from "@josepanz/guardian-core";

const PRINCIPALS = new WeakMap<object, Principal>();

export function setPrincipal(req: object, principal: Principal): void {
  PRINCIPALS.set(req, principal);
  Object.defineProperty(req, "principal", {
    value: principal,
    enumerable: false,
    configurable: true,
  });
}

export const getPrincipal = (req: object): Principal | undefined => PRINCIPALS.get(req);

/** Como `getPrincipal`, pero lanza si falta (el middleware siempre lo fija antes del handler). */
export function currentPrincipal(req: object): Principal {
  const p = PRINCIPALS.get(req);
  if (p === undefined) throw new Error("PRINCIPAL_MISSING");
  return p;
}
