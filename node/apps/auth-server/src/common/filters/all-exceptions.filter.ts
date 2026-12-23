// Filtro global de errores. Patrón: boundary de errores — hacia afuera SIEMPRE una respuesta
// genérica (RFC 9457 `problem+json` en la API; `error`/`error_description` en /oauth2/*), con
// `traceId`. Nunca stack, mensaje de excepción, SQL ni texto de un IdP. El detalle va al log
// solo como nombre y código estable (sin mensajes que podrían contener PII o secretos).
import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
} from "@nestjs/common";
import type { Request, Response } from "express";
import {
  PolicyViolationException,
  PreconditionFailedException,
  RateLimitedException,
} from "../http/problem.exceptions";
import { currentTraceId } from "../http/request-context";
import { NATIVE_ERROR_DESCRIPTIONS, NativeLoginError } from "../http/native-login.error";
import { OAuthError, oauthErrorDescription } from "../oauth/oauth-error";

const TITLES: Readonly<Record<number, string>> = {
  400: "Solicitud inválida",
  401: "No autenticado",
  403: "Acceso denegado",
  404: "No encontrado",
  405: "Método no permitido",
  409: "Conflicto",
  412: "Precondición fallida",
  413: "Cuerpo demasiado grande",
  415: "Tipo de contenido no soportado",
  422: "Entidad no procesable",
  429: "Demasiadas solicitudes",
  503: "Servicio no disponible",
};

const OAUTH_ERRORS: Readonly<Record<number, string>> = {
  400: "invalid_request",
  401: "invalid_client",
  403: "access_denied",
  429: "temporarily_unavailable",
  503: "temporarily_unavailable",
};

/** Códigos de la API de login nativo (`/v1/native/*`) según el estado HTTP de una excepción genérica. */
const NATIVE_ERRORS: Readonly<Record<number, keyof typeof NATIVE_ERROR_DESCRIPTIONS>> = {
  400: "invalid_request",
  401: "invalid_grant",
  403: "captcha_required", // el único 403 que no es un NativeLoginError explícito es el del captcha
  404: "invalid_request", // flujo inexistente, vencido o de otro cliente: no se distingue
  429: "temporarily_unavailable",
  503: "temporarily_unavailable",
};

/** Estado de un error de middleware (body-parser usa `http-errors`: `status` numérico 4xx). */
function externalClientStatus(exception: unknown): number | undefined {
  if (typeof exception !== "object" || exception === null) return undefined;
  for (const key of ["status", "statusCode"] as const) {
    const v = (exception as Record<string, unknown>)[key];
    if (typeof v === "number" && v >= 400 && v < 500) return v;
  }
  return undefined;
}

/**
 * Saturación transitoria de la base (Prisma): P2024 = sin conexión libre en el pool a tiempo, P2028 =
 * la transacción no pudo abrirse o venció. No es un fallo del pedido: 503 con `Retry-After`.
 */
const TRANSIENT_DB_CODES = new Set(["P2024", "P2028"]);
export const TRANSIENT_DB_RETRY_AFTER_SECONDS = 2;

export function isTransientDbError(exception: unknown): boolean {
  if (typeof exception !== "object" || exception === null || !("code" in exception)) return false;
  const code = exception.code;
  return typeof code === "string" && TRANSIENT_DB_CODES.has(code);
}

/** Estado HTTP exterior: solo los de la lista; todo lo demás es 500 genérico. */
export function publicStatus(exception: unknown): number {
  if (isTransientDbError(exception)) return 503;
  const status =
    exception instanceof HttpException
      ? exception.getStatus()
      : (externalClientStatus(exception) ?? 500);
  return status in TITLES ? status : status >= 400 && status < 500 ? 400 : 500;
}

function internalCode(exception: unknown): string {
  if (exception instanceof OAuthError || exception instanceof NativeLoginError) {
    return exception.reason.slice(0, 60);
  }
  if (typeof exception === "object" && exception !== null && "code" in exception) {
    const code = exception.code;
    if (typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code)) return code;
  }
  return exception instanceof Error ? exception.name : "UnknownError";
}

@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  private readonly logger = new Logger("Errors");

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const req = http.getRequest<Request>();
    const res = http.getResponse<Response>();
    const status = publicStatus(exception);
    const traceId = currentTraceId();
    if (res.headersSent) return;

    this.logger.warn(
      `status=${String(status)} method=${req.method} code=${internalCode(exception)}`,
      "AllExceptionsFilter",
    );
    if (isTransientDbError(exception)) {
      res.setHeader("Retry-After", String(TRANSIENT_DB_RETRY_AFTER_SECONDS));
    }

    if (exception instanceof NativeLoginError || req.path.startsWith("/v1/native/")) {
      const code =
        exception instanceof NativeLoginError
          ? exception.nativeCode
          : (NATIVE_ERRORS[status] ?? "invalid_request");
      if (exception instanceof RateLimitedException) {
        res.setHeader("Retry-After", String(Math.max(1, Math.ceil(exception.retryAfterSeconds))));
      }
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Pragma", "no-cache");
      res.status(status).json({ error: code, error_description: NATIVE_ERROR_DESCRIPTIONS[code] });
      return;
    }
    if (exception instanceof OAuthError) {
      // Descripción fija por código; el motivo interno (`reason`) solo se registra arriba.
      if (exception.wwwAuthenticate !== undefined) {
        res.setHeader("WWW-Authenticate", exception.wwwAuthenticate);
      }
      res.setHeader("Pragma", "no-cache");
      res.status(status).json({
        error: exception.oauthCode,
        error_description: oauthErrorDescription(exception.oauthCode),
      });
      return;
    }
    if (status === 401) res.setHeader("WWW-Authenticate", 'Bearer realm="guardian"');
    if (exception instanceof RateLimitedException) {
      res.setHeader("Retry-After", String(Math.max(1, Math.ceil(exception.retryAfterSeconds))));
    }
    const extensions =
      exception instanceof PolicyViolationException
        ? { code: exception.code, reasons: exception.reasons }
        : exception instanceof PreconditionFailedException
          ? { code: exception.code }
          : {};
    if (req.path.startsWith("/oauth2/")) {
      res
        .status(status)
        .json({ error: OAUTH_ERRORS[status] ?? "server_error", error_description: "Error" });
      return;
    }
    res
      .status(status)
      .type("application/problem+json")
      .json({
        type: "about:blank",
        title: TITLES[status] ?? "Error interno",
        status,
        ...extensions,
        ...(traceId === undefined ? {} : { traceId }),
      });
  }
}
