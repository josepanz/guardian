// Error de protocolo OAuth 2.1 (RFC 6749 §5.2, RFC 6750, RFC 9449). Patrón: error de dominio con
// código estable del protocolo — el filtro global lo serializa como `{error, error_description}`
// con una descripción FIJA por código (nunca texto del llamador ni de un IdP). El motivo interno
// (`reason`) va solo a logs y auditoría, sin secretos.
import { HttpException } from "@nestjs/common";

export type OAuthErrorCode =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "invalid_scope"
  | "invalid_target"
  | "invalid_token"
  | "invalid_dpop_proof"
  | "access_denied"
  | "login_required"
  | "consent_required"
  | "insufficient_scope"
  | "insufficient_user_authentication"
  | "server_error"
  | "temporarily_unavailable"
  // Device authorization grant (RFC 8628 §3.5)
  | "authorization_pending"
  | "slow_down"
  | "expired_token";

const DESCRIPTIONS: Readonly<Record<OAuthErrorCode, string>> = {
  invalid_request: "La solicitud es inválida.",
  invalid_client: "Autenticación de cliente fallida.",
  invalid_grant: "La concesión es inválida, expiró o ya fue usada.",
  unauthorized_client: "El cliente no está autorizado para este grant.",
  unsupported_grant_type: "Grant no soportado.",
  invalid_scope: "Scope inválido.",
  invalid_target: "Recurso o audiencia inválidos.",
  invalid_token: "Token inválido.",
  invalid_dpop_proof: "Prueba DPoP inválida.",
  access_denied: "Acceso denegado.",
  login_required: "Se requiere autenticación.",
  consent_required: "Se requiere consentimiento.",
  insufficient_scope: "Scope insuficiente.",
  insufficient_user_authentication: "Se requiere una autenticación más fuerte o más reciente.",
  server_error: "Error del servidor.",
  temporarily_unavailable: "Servicio temporalmente no disponible.",
  authorization_pending: "La autorización del usuario sigue pendiente.",
  slow_down: "Consultaste demasiado rápido: aumentá el intervalo.",
  expired_token: "El código del dispositivo expiró.",
};

const STATUS: Readonly<Record<OAuthErrorCode, number>> = {
  invalid_request: 400,
  invalid_client: 401,
  invalid_grant: 400,
  unauthorized_client: 400,
  unsupported_grant_type: 400,
  invalid_scope: 400,
  invalid_target: 400,
  invalid_token: 401,
  invalid_dpop_proof: 400,
  access_denied: 403,
  login_required: 400,
  consent_required: 400,
  insufficient_scope: 403,
  insufficient_user_authentication: 401,
  server_error: 500,
  temporarily_unavailable: 503,
  authorization_pending: 400,
  slow_down: 400,
  expired_token: 400,
};

export function oauthErrorDescription(code: OAuthErrorCode): string {
  return DESCRIPTIONS[code];
}

export interface OAuthErrorOptions {
  /** Código interno estable para logs/auditoría (nunca secretos ni PII). */
  readonly reason?: string;
  /** Valor del header `WWW-Authenticate` (401). */
  readonly wwwAuthenticate?: string;
  readonly status?: number;
}

export class OAuthError extends HttpException {
  readonly oauthCode: OAuthErrorCode;
  readonly reason: string;
  readonly wwwAuthenticate: string | undefined;

  constructor(code: OAuthErrorCode, options: OAuthErrorOptions = {}) {
    super(DESCRIPTIONS[code], options.status ?? STATUS[code]);
    this.name = "OAuthError";
    this.oauthCode = code;
    this.reason = options.reason ?? code;
    this.wwwAuthenticate = options.wwwAuthenticate;
  }
}

export function isOAuthError(e: unknown): e is OAuthError {
  return e instanceof OAuthError;
}
