// Campo señuelo de los formularios públicos (login, registro y reset). Patrón: interceptor declarativo
// (corre antes del pipe de validación). Un humano no ve el campo y lo deja vacío; si llega con valor
// (y `AUTH_HONEYPOT_FIELD` está definido) la petición se trata como la falla genérica de esa ruta,
// sin ejecutar el handler ni revelar el motivo. El campo se quita siempre del body para que un
// formulario que lo mande vacío no choque con la lista cerrada del DTO.
import {
  BadRequestException,
  type CallHandler,
  type ExecutionContext,
  Inject,
  Injectable,
  type NestInterceptor,
  SetMetadata,
  UnauthorizedException,
  UseInterceptors,
  applyDecorators,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import type { Request } from "express";
import { of, type Observable } from "rxjs";
import { APP_CONFIG, type AppConfig } from "../../core/config";

/** Nombre del señuelo cuando la función está apagada o no se configuró otro. */
export const DEFAULT_HONEYPOT_FIELD = "website";
const OUTCOME_KEY = "guardian:honeypotOutcome";

/** Respuesta ante un señuelo relleno: la misma que la falla genérica (o el éxito) de la ruta. */
export type HoneypotOutcome = "unauthorized" | "bad-request" | "accepted";

@Injectable()
export class HoneypotInterceptor implements NestInterceptor {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly reflector: Reflector,
  ) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const body: unknown = context.switchToHttp().getRequest<Request>().body;
    if (typeof body !== "object" || body === null) return next.handle();
    const record = body as Record<string, unknown>;
    const field = this.config.honeypotField;
    const value = field === "" ? undefined : record[field];
    const tripped = value !== undefined && value !== null && value !== "";
    Reflect.deleteProperty(record, DEFAULT_HONEYPOT_FIELD);
    if (field !== "") Reflect.deleteProperty(record, field);
    if (!tripped) return next.handle();
    const outcome = this.reflector.get<HoneypotOutcome>(OUTCOME_KEY, context.getHandler());
    if (outcome === "accepted") return of({});
    if (outcome === "bad-request") throw new BadRequestException();
    throw new UnauthorizedException();
  }
}

export const Honeypot = (outcome: HoneypotOutcome): MethodDecorator =>
  applyDecorators(SetMetadata(OUTCOME_KEY, outcome), UseInterceptors(HoneypotInterceptor));
