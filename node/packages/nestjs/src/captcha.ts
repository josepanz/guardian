// Subpath `/captcha`: guard que confirma el token de captcha contra `siteverify` (compatible con
// Turnstile). Patrón: guard + metadata. Fallo cerrado: sin token, sin secreta o con el servidor
// caído no pasa. Va ANTES (en el orden de guards) del consumo del token solo si se declara primero:
// CSRF/Origin se validan antes para no quemar un token de un solo uso con una request inválida.
import {
  type CanActivate,
  type DynamicModule,
  type ExecutionContext,
  Inject,
  Injectable,
  Module,
  Optional,
  ServiceUnavailableException,
  UnauthorizedException,
  UseGuards,
  applyDecorators,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import {
  AccessError,
  captchaTokenOf,
  checkCaptcha,
  guardianRequestFrom,
  parseGuardianMode,
  routeLabel,
  verifyCaptchaSiteverify,
  type CaptchaVerifyOptions,
  type GuardianLog,
  type GuardianMode,
  type NodeRequestLike,
} from "@josepanz/guardian-core";
import { MODE_KEY } from "./decorators.js";
import { templateOf } from "./guardian.guard.js";

export const GUARDIAN_CAPTCHA_OPTIONS = Symbol("GUARDIAN_CAPTCHA_OPTIONS");

export interface CaptchaModuleOptions extends CaptchaVerifyOptions {
  /** `off` | `shadow` | `enforce` (default `enforce`); `@AccessMode()` lo cambia por ruta. */
  readonly mode?: GuardianMode;
  /** Destino de los eventos de `shadow` (default: JSON por línea en stderr). */
  readonly log?: GuardianLog;
}

@Injectable()
export class CaptchaGuard implements CanActivate {
  private readonly defaultMode: GuardianMode;

  constructor(
    @Inject(GUARDIAN_CAPTCHA_OPTIONS) private readonly options: CaptchaModuleOptions,
    @Optional() @Inject(Reflector) private readonly reflector?: Reflector,
  ) {
    this.defaultMode = parseGuardianMode(options.mode); // inválido: no arranca
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<NodeRequestLike>();
    const g = guardianRequestFrom(req);
    const mode =
      this.reflector?.getAllAndOverride<GuardianMode | undefined>(MODE_KEY, [
        context.getHandler(),
        context.getClass(),
      ]) ?? this.defaultMode;
    try {
      await checkCaptcha({
        mode,
        route: routeLabel(g.method, g.target, templateOf(req)),
        log: this.options.log,
        verify: () =>
          verifyCaptchaSiteverify(this.options, { token: captchaTokenOf(g), remoteIp: g.ip }),
      });
      return true;
    } catch (e) {
      if (e instanceof AccessError && e.status === 503) throw new ServiceUnavailableException();
      if (e instanceof AccessError) throw new UnauthorizedException();
      throw e;
    }
  }
}

/** `@RequireCaptcha()`: exige un token válido en `X-Captcha-Token` antes del handler. */
export const RequireCaptcha = (): MethodDecorator & ClassDecorator =>
  applyDecorators(UseGuards(CaptchaGuard));

@Module({})
export class GuardianCaptchaModule {
  /** Marca de instancia: el módulo es un contenedor de Nest, no una utilidad estática. */
  readonly module = "GuardianCaptchaModule";

  static forRoot(options: CaptchaModuleOptions): DynamicModule {
    return {
      module: GuardianCaptchaModule,
      global: true,
      providers: [{ provide: GUARDIAN_CAPTCHA_OPTIONS, useValue: options }, CaptchaGuard],
      exports: [GUARDIAN_CAPTCHA_OPTIONS, CaptchaGuard],
    };
  }
}
