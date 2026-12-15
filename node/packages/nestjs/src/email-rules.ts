// Reglas de email en NestJS (opcional). Patrón: módulo + guard declarativo.
//   EmailRulesModule.forRoot({ client })                registra el `EmailRulesClient` (core)
//   @CheckEmail({ ruleset: "alta-usuarios" })           valida `body.email` antes del handler
//   @CheckEmail({ ruleset, field: "query.email" })      o la ruta que se indique (body|query|params|headers)
// Un email no permitido responde 422 `{ "error": "email_not_allowed" }` SIN decir qué regla ni por qué.
// En modo `shadow` del cliente nunca se bloquea. El guard NO es global: se aplica por ruta o clase.
import {
  type CanActivate,
  type DynamicModule,
  type ExecutionContext,
  Inject,
  Injectable,
  Module,
  SetMetadata,
  UnprocessableEntityException,
  UseGuards,
  applyDecorators,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { EmailNotAllowedError, type EmailRulesClient } from "@josepanz/guardian-core";

export const EMAIL_RULES_CLIENT = Symbol("EMAIL_RULES_CLIENT");
export const EMAIL_RULES_KEY = "guardian:emailRules";

export interface CheckEmailOptions {
  /** Código del ruleset del tenant (p. ej. `alta-usuarios`). */
  readonly ruleset: string;
  /** Dónde está el email en la request: `body.email` (default), `query.email`, `params.email`, `headers.x-email`. */
  readonly field?: string;
}

const SOURCES = new Set(["body", "query", "params", "headers"]);

/** Lee `fuente.campo` de la request; cualquier otra cosa que un string es `""` (el servicio la rechaza). */
export function readEmail(req: object, field: string): string {
  const [source, name, ...rest] = field.split(".");
  if (source === undefined || name === undefined || rest.length > 0 || !SOURCES.has(source)) {
    return "";
  }
  const bag = (req as Record<string, unknown>)[source];
  if (typeof bag !== "object" || bag === null) return "";
  const value = (bag as Record<string, unknown>)[name];
  return typeof value === "string" ? value : "";
}

@Injectable()
export class EmailRulesGuard implements CanActivate {
  constructor(
    @Inject(EMAIL_RULES_CLIENT) private readonly client: EmailRulesClient,
    @Inject(Reflector) private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const opts = this.reflector.getAllAndOverride<CheckEmailOptions | undefined>(EMAIL_RULES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    // Fallo cerrado: usar el guard sin `@CheckEmail` es un error de configuración, no un pase libre.
    if (opts === undefined) throw new Error("EMAIL_RULES_NOT_CONFIGURED");
    const req = context.switchToHttp().getRequest<object>();
    try {
      await this.client.assertAllowed(opts.ruleset, readEmail(req, opts.field ?? "body.email"));
      return true;
    } catch (e) {
      if (e instanceof EmailNotAllowedError) {
        throw new UnprocessableEntityException({ error: "email_not_allowed" });
      }
      throw e;
    }
  }
}

/** Valida el email de la request contra un ruleset (equivale a `@UseGuards(EmailRulesGuard)` + metadata). */
export const CheckEmail = (options: CheckEmailOptions): MethodDecorator & ClassDecorator =>
  applyDecorators(SetMetadata(EMAIL_RULES_KEY, options), UseGuards(EmailRulesGuard));

@Module({})
export class EmailRulesModule {
  /** Marca de instancia: el módulo es un contenedor de Nest, no una utilidad estática. */
  readonly module = "EmailRulesModule";

  static forRoot(options: { readonly client: EmailRulesClient }): DynamicModule {
    return {
      module: EmailRulesModule,
      global: true,
      providers: [{ provide: EMAIL_RULES_CLIENT, useValue: options.client }, EmailRulesGuard],
      exports: [EMAIL_RULES_CLIENT, EmailRulesGuard],
    };
  }
}
