// Guards de CSRF y Origin. Patrón: guard declarativo que se lista ANTES de `CaptchaGuard` en
// `@UseGuards(...)`: Nest los ejecuta en orden, así una request con CSRF vencido o Origin inválido
// se rechaza sin consumir el token de captcha (de un solo uso). Mismas reglas y errores que
// `CsrfService`; no cambia la respuesta (403 genérico).
import { type CanActivate, type ExecutionContext, Injectable } from "@nestjs/common";
import type { Request } from "express";
import { CsrfService } from "./csrf.service";

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" ? v : undefined;

const ID_MAX = 128;

/** Login de una interacción: Origin + token CSRF ligado al id de la interacción (`:id`). */
@Injectable()
export class InteractionCsrfGuard implements CanActivate {
  constructor(private readonly csrf: CsrfService) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<Request>();
    const params = req.params as Readonly<Record<string, string | undefined>>;
    this.csrf.assertRequest(
      {
        csrfToken: header(req.headers["x-csrf-token"]),
        origin: header(req.headers.origin),
        secFetchSite: header(req.headers["sec-fetch-site"]),
      },
      (params.id ?? "").slice(0, ID_MAX),
      this.csrf.interactionOrigins(),
    );
    return true;
  }
}

/** Formularios públicos sin sesión (registro, reset): Origin obligatorio. */
@Injectable()
export class OriginGuard implements CanActivate {
  constructor(private readonly csrf: CsrfService) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<Request>();
    this.csrf.assertOriginOnly({
      origin: header(req.headers.origin),
      secFetchSite: header(req.headers["sec-fetch-site"]),
    });
    return true;
  }
}
