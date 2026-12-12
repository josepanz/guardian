// Decorators declarativos. Patrón: metadata que solo anota la ruta; `GuardianGuard` la hace cumplir
// con deny por defecto (una ruta sin declaración es 403, aunque la credencial sea válida).
//   @Public()                    sin identidad
//   @Authenticated()             basta con estar autenticado
//   @RequirePermissions(a, b)    TODOS los permisos `recurso:acción`
//   @RequireScopes(a, b)         TODOS los scopes (o `@RequireAnyScope`)
//   @RequireAcr(acr, maxAge?)    step-up RFC 9470
//   @AcceptCredentials(...tipos) limita los tipos de credencial (`bearer`, `api_key`, `basic`, `grs1`)
//   @Policy(anyOf(...))          composición explícita (anyOf/allOf de core)
import { SetMetadata, createParamDecorator, type ExecutionContext } from "@nestjs/common";
import {
  allOf as coreAllOf,
  anyOf as coreAnyOf,
  leaf,
  type Leaf,
  type PolicyNode,
  type Principal,
} from "@josepanz/guardian-core";

export const IS_PUBLIC_KEY = "guardian:isPublic";
export const AUTHENTICATED_KEY = "guardian:authenticated";
export const PERMISSIONS_KEY = "guardian:permissions";
export const SCOPES_KEY = "guardian:scopes";
export const ACR_KEY = "guardian:acr";
export const ACCEPT_KEY = "guardian:accept";
export const POLICY_KEY = "guardian:policy";
export const PRINCIPAL_KEY = "guardianPrincipal";

const PRINCIPALS = new WeakMap<object, Principal>();

/** Fija la identidad autenticada de la request (la lee `@CurrentPrincipal()` y `/mfa`). */
export function setPrincipal(req: object, principal: Principal): void {
  PRINCIPALS.set(req, principal);
  Object.defineProperty(req, PRINCIPAL_KEY, {
    value: principal,
    enumerable: false,
    configurable: true,
  });
}

export const getPrincipal = (req: object): Principal | undefined => PRINCIPALS.get(req);

type Decorator = MethodDecorator & ClassDecorator;
type Required1<T> = readonly [T, ...T[]];

export const Public = (): Decorator => SetMetadata(IS_PUBLIC_KEY, true);
export const Authenticated = (): Decorator => SetMetadata(AUTHENTICATED_KEY, true);
export const RequirePermissions = (...permissions: Required1<string>): Decorator =>
  SetMetadata(PERMISSIONS_KEY, permissions);
export const RequireScopes = (...scopes: Required1<string>): Decorator =>
  SetMetadata(SCOPES_KEY, { scopes, match: "all" });
export const RequireAnyScope = (...scopes: Required1<string>): Decorator =>
  SetMetadata(SCOPES_KEY, { scopes, match: "any" });
export const RequireAcr = (acr: string, maxAge?: number): Decorator =>
  SetMetadata(ACR_KEY, { acr, maxAge });
export const AcceptCredentials = (...types: Required1<string>): Decorator =>
  SetMetadata(ACCEPT_KEY, types);

/** Política explícita: `@Policy(anyOf(userLeaf, clientLeaf))`. */
export const Policy = (node: PolicyNode): Decorator => SetMetadata(POLICY_KEY, node);

/** Alternativa de `anyOf`/`allOf`: acepta tipos de credencial y exigencias. */
export type Alternative = Omit<Leaf, "kind">;

/**
 * `anyOf(a, b)` como decorator: la ruta acepta la identidad que cumpla ALGUNA alternativa, p. ej.
 * `anyOf({ accept: ["bearer"], permissions: ["orders:read"] }, { accept: ["api_key"], scopes: ["orders:read"] })`.
 */
export const anyOf = (...alternatives: Required1<Alternative>): Decorator =>
  Policy(coreAnyOf(...alternatives.map((a) => leaf(a))));

/** `allOf(a, b)` como decorator: deben cumplirse todas las alternativas. */
export const allOf = (...alternatives: Required1<Alternative>): Decorator =>
  Policy(coreAllOf(...alternatives.map((a) => leaf(a))));

/** Inyecta el `Principal` que dejó el guard. */
export const CurrentPrincipal = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const principal = getPrincipal(ctx.switchToHttp().getRequest<object>());
  if (principal === undefined) throw new Error("PRINCIPAL_MISSING"); // el guard siempre lo fija
  return principal;
});
