// Contrato de los grants del endpoint de token. Patrón: template method + strategy — el
// `TokenEndpointService` fija el esqueleto (validar grant y cliente, DPoP, emitir, auditar) y cada
// `GrantHandler` aporta solo lo propio de su grant. Agregar un grant = registrar un handler.
import type { Client, Tenant } from "@prisma/client";
import type { ClientAuthMethod } from "../clients/client-auth.service";
import type { OAuthParams } from "../oauth/params";
import type { CsrfRequestContext } from "../session/csrf.service";

export interface GrantContext {
  readonly client: Client;
  readonly tenant: Tenant;
  readonly method: ClientAuthMethod;
  readonly params: OAuthParams;
  /** Thumbprint DPoP de la prueba presentada, si hubo. */
  readonly dpopJkt: string | undefined;
  /** IP real de la request (`req.ip`). */
  readonly ip?: string | undefined;
  /** Presente cuando el refresh token llegó por cookie (BFF): exige CSRF y Origin. */
  readonly cookieRefresh: { readonly token: string; readonly csrf: CsrfRequestContext } | undefined;
}

export interface TokenResult {
  readonly accessToken: string;
  readonly tokenType: "Bearer" | "DPoP";
  readonly expiresIn: number;
  readonly scope: string;
  readonly refreshToken?: string;
  readonly refreshExpiresIn?: number;
  readonly idToken?: string;
  readonly issuedTokenType?: string;
  /** `sid` de la sesión de usuario (para el CSRF en modo cookie). */
  readonly sid?: string;
}

export abstract class GrantHandler {
  /** Valor de `grant_type` que atiende. */
  abstract readonly grantType: string;
  abstract handle(ctx: GrantContext): Promise<TokenResult>;
}

export const GRANT_HANDLERS = Symbol("GRANT_HANDLERS");

export const GRANT = {
  authorizationCode: "authorization_code",
  clientCredentials: "client_credentials",
  refreshToken: "refresh_token",
  tokenExchange: "urn:ietf:params:oauth:grant-type:token-exchange",
  jwtBearer: "urn:ietf:params:oauth:grant-type:jwt-bearer",
  deviceCode: "urn:ietf:params:oauth:grant-type:device_code",
  appAttestation: "urn:guardian:grant-type:app-attestation",
} as const;

/** Prohibidos por OAuth 2.1 / RFC 9700: nunca se atienden, ni siquiera si un cliente los declara. */
export const FORBIDDEN_GRANTS: readonly string[] = ["implicit", "password"];
