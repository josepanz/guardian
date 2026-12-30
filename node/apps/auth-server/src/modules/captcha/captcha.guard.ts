// `CaptchaGuard`: exige un token GCT-1 válido en los endpoints marcados con `@RequireCaptcha`.
// Patrón: guard (no middleware) + metadata declarativa. El tenant sale del `:slug` de la ruta o de
// la interacción de login (`:id`). Un tenant o una interacción inexistentes no cambian la respuesta:
// el guard deja pasar y el controlador responde 404/202 como siempre (anti-enumeración). El token
// viaja en la cabecera `X-Captcha-Token` (el body tiene whitelist estricta). IP real: `req.ip`, que
// con `trust proxy` solo toma `X-Forwarded-For` de los CIDR de confianza (TRUSTED_PROXIES).
import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
  NotFoundException,
  SetMetadata,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import type { Request } from "express";
import { InteractionService } from "../interaction/interaction.service";
import { TenantService } from "../tenants/tenant.service";
import { CaptchaEnforcementService } from "./captcha-enforcement.service";
import { ACTION_RE } from "./captcha.types";

export const CAPTCHA_ACTION_KEY = "guardian:captchaAction";
export const CAPTCHA_HEADER = "x-captcha-token";
const ID_MAX = 128;

export const RequireCaptcha = (action: string): MethodDecorator =>
  SetMetadata(CAPTCHA_ACTION_KEY, action);

@Injectable()
export class CaptchaGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly enforcement: CaptchaEnforcementService,
    private readonly tenants: TenantService,
    private readonly interactions: InteractionService,
  ) {}

  private async tenantIdOf(req: Request): Promise<string | undefined> {
    const params = req.params as Readonly<Record<string, string | undefined>>;
    if (params.slug !== undefined) {
      return (await this.tenants.findActiveBySlug(params.slug.slice(0, 64)))?.id;
    }
    if (params.id !== undefined) {
      try {
        return (await this.interactions.load(params.id.slice(0, ID_MAX))).tenant.id;
      } catch (e) {
        if (e instanceof NotFoundException) return undefined;
        throw e;
      }
    }
    return undefined;
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const action = this.reflector.get<unknown>(CAPTCHA_ACTION_KEY, context.getHandler());
    if (typeof action !== "string" || !ACTION_RE.test(action)) return false; // mal declarado: cierra
    const req = context.switchToHttp().getRequest<Request>();
    const tenantId = await this.tenantIdOf(req);
    if (tenantId === undefined) return true;
    const header = req.headers[CAPTCHA_HEADER];
    await this.enforcement.enforce(
      tenantId,
      action,
      typeof header === "string" ? header : undefined,
      req.ip,
      req.headers["user-agent"],
    );
    return true;
  }
}
