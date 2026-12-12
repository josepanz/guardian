// Subpath `/bff`: sesión BFF para `guardian-react` sobre NestJS. Patrón: módulo dinámico con un
// controlador delgado sobre `BffSession` del core (cookies `__Host-`/`__Secure-`, CSRF, Origin y
// refresh viven allí). Registra `GET /v1/session`, `GET /v1/session/csrf`, `POST /v1/session/refresh`
// y `POST /v1/session/logout` como `@Public()` (la identidad la valida el BFF contra el auth-server).
import {
  Controller,
  Get,
  Inject,
  Module,
  Post,
  Req,
  Res,
  type DynamicModule,
} from "@nestjs/common";
import { BffSession, type BffOptions, type BffRequest } from "@josepanz/guardian-core";
import { Public } from "./decorators.js";

export { BffSession };
export type { BffOptions };

export const GUARDIAN_BFF = Symbol("GUARDIAN_BFF");

/** Subconjunto estructural de la respuesta de Express (sin importar sus tipos). */
interface ResLike {
  status(code: number): ResLike;
  setHeader(name: string, value: string | string[]): unknown;
  json(body: unknown): unknown;
  end(): unknown;
}

@Controller("v1/session")
export class BffController {
  constructor(@Inject(GUARDIAN_BFF) private readonly session: BffSession) {}

  /** Respuesta manual (no passthrough): así el estado lo fija el BFF y no el `201` por defecto de POST. */
  private async run(route: string, req: BffRequest, res: ResLike): Promise<void> {
    const r = await this.session.handle(req, route);
    res.setHeader("Cache-Control", "no-store");
    if (r.setCookie.length > 0) res.setHeader("Set-Cookie", [...r.setCookie]);
    res.status(r.status);
    if (r.body === undefined) res.end();
    else res.json(r.body);
  }

  @Get()
  @Public()
  get(@Req() req: BffRequest, @Res() res: ResLike): Promise<void> {
    return this.run("/", req, res);
  }

  @Get("csrf")
  @Public()
  csrf(@Req() req: BffRequest, @Res() res: ResLike): Promise<void> {
    return this.run("/csrf", req, res);
  }

  @Post("refresh")
  @Public()
  refresh(@Req() req: BffRequest, @Res() res: ResLike): Promise<void> {
    return this.run("/refresh", req, res);
  }

  @Post("logout")
  @Public()
  logout(@Req() req: BffRequest, @Res() res: ResLike): Promise<void> {
    return this.run("/logout", req, res);
  }
}

@Module({})
export class GuardianBffModule {
  /** Marca de instancia: el módulo es un contenedor de Nest, no una utilidad estática. */
  readonly module = "GuardianBffModule";

  static forRoot(options: BffOptions | BffSession): DynamicModule {
    return {
      module: GuardianBffModule,
      controllers: [BffController],
      providers: [
        {
          provide: GUARDIAN_BFF,
          useValue: options instanceof BffSession ? options : new BffSession(options),
        },
      ],
      exports: [GUARDIAN_BFF],
    };
  }
}
