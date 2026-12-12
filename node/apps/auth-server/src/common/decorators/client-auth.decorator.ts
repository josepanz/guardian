// Metadata declarativa del API Client unificado. Patrón: decorators que solo anotan la ruta; el
// guard global (`PermissionsGuard`) los hace cumplir con deny por defecto.
//   @ClientAuth({ modes?, profile? })  la ruta acepta un API Client (cualquier modo, o los listados)
//   @RequireScopes(a, b)               el cliente necesita TODOS los scopes (`dominio:acción`)
//   @RequireAnyScope(a, b)             basta con UNO
//   anyOf({ ... })                     la ruta acepta un usuario con permisos O un API Client
import { SetMetadata, applyDecorators } from "@nestjs/common";
import type { ClientAuthMode } from "../auth/client-principal";
import { RequirePermissions } from "./require-permissions.decorator";

export const CLIENT_AUTH_KEY = "guardian:clientAuth";
export const REQUIRED_SCOPES_KEY = "guardian:requiredScopes";

export interface ClientAuthOptions {
  /** Modos aceptados por la ruta (sin lista: cualquiera habilitado en el cliente). */
  readonly modes?: readonly ClientAuthMode[];
  /** Nombre del `ClientProfile` que debe tener el cliente (p. ej. `backoffice`). */
  readonly profile?: string;
}

export interface RequiredScopes {
  readonly scopes: readonly string[];
  readonly match: "all" | "any";
}

export const ClientAuth = (options: ClientAuthOptions = {}): MethodDecorator & ClassDecorator =>
  SetMetadata(CLIENT_AUTH_KEY, options);

export const RequireScopes = (
  ...scopes: readonly [string, ...string[]]
): MethodDecorator & ClassDecorator =>
  SetMetadata(REQUIRED_SCOPES_KEY, { scopes, match: "all" } satisfies RequiredScopes);

export const RequireAnyScope = (
  ...scopes: readonly [string, ...string[]]
): MethodDecorator & ClassDecorator =>
  SetMetadata(REQUIRED_SCOPES_KEY, { scopes, match: "any" } satisfies RequiredScopes);

/**
 * `anyOf(userJwt, client)`: la ruta acepta un usuario administrador con `permissions` o un API
 * Client (con `client` opciones). Con Bearer se intenta primero el usuario y, si ese token no es
 * de un usuario, el cliente; Basic, `x-api-key` y GRS-1 son siempre de cliente.
 */
export function anyOf(spec: {
  readonly permissions: readonly [string, ...string[]];
  readonly client?: ClientAuthOptions;
}): MethodDecorator & ClassDecorator {
  return applyDecorators(ClientAuth(spec.client ?? {}), RequirePermissions(...spec.permissions));
}
