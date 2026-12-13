// Interceptor global del contexto de auditoría de datos. Patrón: interceptor que abre un contexto
// ambiente (AsyncLocalStorage) — en las rutas de administración con identidad, las escrituras de
// esa request llevan a los triggers quién (usuario), por qué (`X-Change-Reason`), el trace id, la
// IP y el user agent. Las lecturas no abren contexto. Corre después de los guards (ya hay principal).
import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  type NestInterceptor,
} from "@nestjs/common";
import type { Request } from "express";
import { Observable } from "rxjs";
import { PRINCIPAL_KEY, type PrincipalRequest } from "../../common/auth/principal";
import { currentTraceId } from "../../common/http/request-context";
import { runWithAuditContext } from "../../core/prisma/audit-context";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" && v !== "" ? v : undefined;

@Injectable()
export class AuditContextInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    if (context.getType() !== "http") return next.handle();
    const req = context.switchToHttp().getRequest<Request & PrincipalRequest>();
    const principal = req[PRINCIPAL_KEY];
    if (principal === undefined || SAFE_METHODS.has(req.method)) return next.handle();
    const ctx = {
      actor: `user:${principal.userPublicId}`,
      reason: header(req.headers["x-change-reason"]),
      traceId: currentTraceId(),
      ip: principal.ip,
      userAgent: header(req.headers["user-agent"]),
    };
    return new Observable((subscriber) =>
      runWithAuditContext(ctx, () => next.handle().subscribe(subscriber)),
    );
  }
}
