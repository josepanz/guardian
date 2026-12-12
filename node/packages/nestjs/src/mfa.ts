// Subpath `/mfa`: step-up RFC 9470 como guard independiente. Patrón: guard + metadata. Sirve cuando
// la identidad la resolvió otro mecanismo (otro guard o Passport) y la ruta solo exige un `acr`
// mínimo y/o autenticación reciente. Si no alcanza: 401 con `WWW-Authenticate:
// error="insufficient_user_authentication"` y los `acr_values`/`max_age` que el cliente debe pedir.
// Sin identidad o sin `acr`/`auth_time` en ella: no cumple (fallo cerrado).
import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
  SetMetadata,
  UnauthorizedException,
  UseGuards,
  applyDecorators,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { AccessError, authorize, type StepUpNeed } from "@josepanz/guardian-core";
import { getPrincipal } from "./decorators.js";
import { toHttpException } from "./guardian.guard.js";

export const STEP_UP_KEY = "guardian:stepUp";

@Injectable()
export class StepUpGuard implements CanActivate {
  constructor(@Inject(Reflector) private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const need = this.reflector.getAllAndOverride<StepUpNeed | undefined>(STEP_UP_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    const http = context.switchToHttp();
    const principal = getPrincipal(http.getRequest<object>());
    if (need === undefined || principal === undefined) throw new UnauthorizedException();
    try {
      authorize(
        principal,
        {
          ...(need.acr === undefined ? {} : { acr: need.acr }),
          ...(need.maxAge === undefined ? {} : { maxAge: need.maxAge }),
        },
        Math.floor(Date.now() / 1000),
      );
      return true;
    } catch (e) {
      if (e instanceof AccessError) {
        throw toHttpException(e, http.getResponse<{ setHeader(n: string, v: string): unknown }>());
      }
      throw e;
    }
  }
}

/** `@StepUp({ acr, maxAge })`: exige `acr` mínimo y/o `auth_time` reciente. */
export const StepUp = (need: StepUpNeed): MethodDecorator & ClassDecorator =>
  applyDecorators(SetMetadata(STEP_UP_KEY, need), UseGuards(StepUpGuard));
