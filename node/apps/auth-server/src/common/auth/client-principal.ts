// Identidad autenticada de un API Client (oleada 7). Patrón: value object de solo lectura que el
// guard adjunta a la request; los controladores lo reciben con `@CurrentClient()`. Es el
// equivalente de `AdminPrincipal` para identidades máquina a máquina.
import { createParamDecorator, type ExecutionContext } from "@nestjs/common";
import type { Request } from "express";

export type ClientAuthMode = "basic" | "api_key" | "client_credentials" | "signed";

export const CLIENT_AUTH_MODES: readonly ClientAuthMode[] = [
  "basic",
  "api_key",
  "client_credentials",
  "signed",
];

export interface ClientPrincipal {
  /** `ApiClient.id` interno (nunca se expone). */
  readonly apiClientId: string;
  readonly publicId: string;
  /** `client_id` público del cliente (el de `Authorization: Basic`). */
  readonly clientId: string;
  readonly tenantId: string;
  readonly tenantPublicId: string;
  /** Modo con el que se autenticó ESTA request. */
  readonly mode: ClientAuthMode;
  /** Scopes efectivos (en `client_credentials`, los del token acotados a los vigentes). */
  readonly scopes: readonly string[];
  /** Nombre del `ClientProfile` heredado, si tiene. */
  readonly profile: string | undefined;
  /** `kid` de la credencial presentada (api_key y signed). */
  readonly kid: string | undefined;
}

export const CLIENT_PRINCIPAL_KEY = "guardianClient";

export type ClientAuthRequest = Request & {
  [CLIENT_PRINCIPAL_KEY]?: ClientPrincipal;
  /** Cuerpo crudo capturado por el body parser (GRS-1 firma el hash del cuerpo exacto). */
  rawBody?: Buffer;
};

export const CurrentClient = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const principal = ctx.switchToHttp().getRequest<ClientAuthRequest>()[CLIENT_PRINCIPAL_KEY];
  if (principal === undefined) throw new Error("CLIENT_PRINCIPAL_MISSING"); // el guard siempre lo fija
  return principal;
});
