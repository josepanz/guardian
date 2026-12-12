// Errores del pipeline de acceso. Patrón: jerarquía por estado HTTP con código estable; el mensaje
// es genérico y nunca incluye credenciales. Los adapters los traducen a 401, 403 o 503.
import { GuardianError } from "../errors.js";

export abstract class AccessError extends GuardianError {
  abstract readonly status: 401 | 403 | 503;
  /** Valor de `WWW-Authenticate` cuando corresponde. */
  readonly wwwAuthenticate?: string;

  protected constructor(code: string, wwwAuthenticate?: string, cause?: unknown) {
    super(code, cause === undefined ? undefined : { cause });
    if (wwwAuthenticate !== undefined) this.wwwAuthenticate = wwwAuthenticate;
  }
}

/** Sin credencial o credencial inválida: 401 genérico. */
export class AuthenticationError extends AccessError {
  readonly status = 401;
  constructor(code: string, cause?: unknown) {
    super(code, "Bearer", cause);
    this.name = "AuthenticationError";
  }
}

/** Identidad válida pero sin permiso, scope o ámbito suficiente: 403. */
export class AuthorizationError extends AccessError {
  readonly status = 403;
  constructor(code: string) {
    super(code);
    this.name = "AuthorizationError";
  }
}

/** Step-up (RFC 9470): 401 con `error="insufficient_user_authentication"`. */
export class StepUpRequiredError extends AccessError {
  readonly status = 401;
  constructor(
    code: string,
    readonly acr: string | undefined,
    readonly maxAge: number | undefined,
  ) {
    const params = [
      'error="insufficient_user_authentication"',
      'error_description="A different authentication level or a more recent authentication is required"',
      ...(acr === undefined ? [] : [`acr_values="${acr}"`]),
      ...(maxAge === undefined ? [] : [`max_age="${String(maxAge)}"`]),
    ];
    super(code, `Bearer ${params.join(", ")}`);
    this.name = "StepUpRequiredError";
  }
}

/** Dependencia crítica caída (JWKS, store de nonces, validador remoto): se rechaza, 503. */
export class UnavailableError extends AccessError {
  readonly status = 503;
  constructor(code: string, cause?: unknown) {
    super(code, undefined, cause);
    this.name = "UnavailableError";
  }
}

const UNAVAILABLE_CODES = new Set(["STORE_UNAVAILABLE", "JWKS_UNAVAILABLE"]);

/** Traduce cualquier fallo de verificación a un `AccessError`; lo desconocido es un 401 genérico. */
export function toAccessError(e: unknown): AccessError {
  if (e instanceof AccessError) return e;
  if (e instanceof GuardianError) {
    return UNAVAILABLE_CODES.has(e.code)
      ? new UnavailableError(e.code, e)
      : new AuthenticationError(e.code, e);
  }
  return new AuthenticationError("INVALID_CREDENTIAL", e);
}
