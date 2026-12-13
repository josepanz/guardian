// Excepciones HTTP con extensiones RFC 9457 acotadas. Patrón: excepción tipada que el filtro
// global traduce — solo estos campos (códigos y razones de un conjunto cerrado, nunca el valor
// recibido ni texto de terceros) salen en el cuerpo o en cabeceras.
import { HttpException } from "@nestjs/common";

/** 422: una regla de negocio que la persona puede corregir (p. ej. política de contraseñas). */
export class PolicyViolationException extends HttpException {
  constructor(
    readonly code: string,
    readonly reasons: readonly string[],
  ) {
    super("Entidad no procesable", 422);
    this.name = "PolicyViolationException";
  }
}

/** 412: `If-Match` no coincide con la versión vigente del recurso (otro cambio se coló antes). */
export class PreconditionFailedException extends HttpException {
  constructor(readonly code: string) {
    super("Precondición fallida", 412);
    this.name = "PreconditionFailedException";
  }
}

/** 429 con `Retry-After` (bloqueo progresivo por IP). */
export class RateLimitedException extends HttpException {
  constructor(readonly retryAfterSeconds: number) {
    super("Demasiadas solicitudes", 429);
    this.name = "RateLimitedException";
  }
}
