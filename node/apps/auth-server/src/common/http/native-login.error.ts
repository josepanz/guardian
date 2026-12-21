// Error de la API de login nativo (`/v1/native/*`). Patrón: error de dominio con código estable y
// estado HTTP — el filtro global lo serializa como `{error, error_description}` con una descripción
// FIJA por código (nunca texto del llamador ni del IdP), igual que los errores de `/oauth2/*`.
import { HttpException } from "@nestjs/common";

export type NativeErrorCode =
  | "invalid_request"
  | "unauthorized_client"
  | "login_required"
  | "invalid_grant"
  | "access_denied"
  | "captcha_required"
  | "mfa_enrollment_required"
  | "attestation_failed"
  | "temporarily_unavailable";

export const NATIVE_ERROR_DESCRIPTIONS: Readonly<Record<NativeErrorCode, string>> = {
  invalid_request: "La solicitud es inválida.",
  unauthorized_client: "El cliente no está autorizado para el login nativo.",
  login_required: "Se requiere autenticación interactiva.",
  invalid_grant: "Credenciales o prueba de identidad inválidas.",
  access_denied: "Acceso denegado.",
  captcha_required: "Se requiere una verificación anti-bot válida.",
  mfa_enrollment_required: "La cuenta debe registrar un segundo factor con el flujo de navegador.",
  attestation_failed: "No se pudo verificar la integridad de la aplicación.",
  temporarily_unavailable: "Servicio temporalmente no disponible.",
};

export class NativeLoginError extends HttpException {
  constructor(
    readonly nativeCode: NativeErrorCode,
    status: number,
    readonly reason: string,
  ) {
    super(NATIVE_ERROR_DESCRIPTIONS[nativeCode], status);
    this.name = "NativeLoginError";
  }
}
