// `GuardianModule.forRoot / forRootAsync`. Patrón: módulo dinámico que arma el pipeline desde las
// credenciales configuradas. Fallo cerrado por defecto: el guard se registra GLOBAL (`APP_GUARD`),
// así toda ruta exige `@Public()` o una declaración de acceso; sin credenciales configuradas el
// módulo no arranca. Sin `process.env`: toda la configuración llega por parámetros.
import {
  type DynamicModule,
  type FactoryProvider,
  Module,
  type ModuleMetadata,
  type Provider,
} from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import {
  GuardianPipeline,
  type GuardianLog,
  type GuardianMode,
  type RegisteredCredential,
} from "@josepanz/guardian-core";
import { GuardianGuard } from "./guardian.guard.js";
import { GUARDIAN_OPTIONS, GUARDIAN_PIPELINE } from "./tokens.js";

export interface GuardianModuleOptions {
  /** Tipos de credencial aceptados (`jwtCredential`, `apiKeyCredential`, `basicCredential`, ...). */
  readonly credentials: readonly RegisteredCredential[];
  /** Reloj en segundos Unix (pruebas). */
  readonly now?: () => number;
  /** `false` para no registrar el guard global y aplicarlo con `@UseGuards(GuardianGuard)`. */
  readonly global?: boolean;
  /**
   * `off` | `shadow` | `enforce` (default `enforce`, el comportamiento de siempre). `shadow` verifica y
   * registra pero nunca rechaza; `off` no verifica. Se puede cambiar por ruta con `@AccessMode()`.
   * Con un valor inválido el módulo no arranca.
   */
  readonly mode?: GuardianMode;
  /** Destino de los eventos de `shadow` (default: una línea JSON por evento en stderr). */
  readonly log?: GuardianLog;
}

export interface GuardianModuleAsyncOptions extends Pick<ModuleMetadata, "imports"> {
  readonly inject?: FactoryProvider["inject"];
  readonly useFactory: FactoryProvider<GuardianModuleOptions>["useFactory"];
  /** Decide si se registra el guard global (se conoce antes de resolver la factory). */
  readonly global?: boolean;
}

const pipelineProvider: Provider = {
  provide: GUARDIAN_PIPELINE,
  inject: [GUARDIAN_OPTIONS],
  useFactory: (o: GuardianModuleOptions): GuardianPipeline =>
    new GuardianPipeline({
      credentials: o.credentials,
      ...(o.now === undefined ? {} : { now: o.now }),
    }),
};

const guards = (global: boolean | undefined): Provider[] => [
  GuardianGuard,
  ...(global === false ? [] : [{ provide: APP_GUARD, useExisting: GuardianGuard }]),
];

@Module({})
export class GuardianModule {
  /** Marca de instancia: el módulo es un contenedor de Nest, no una utilidad estática. */
  readonly module = "GuardianModule";

  static forRoot(options: GuardianModuleOptions): DynamicModule {
    return {
      module: GuardianModule,
      global: true,
      providers: [
        { provide: GUARDIAN_OPTIONS, useValue: options },
        pipelineProvider,
        ...guards(options.global),
      ],
      exports: [GUARDIAN_PIPELINE, GUARDIAN_OPTIONS, GuardianGuard],
    };
  }

  static forRootAsync(options: GuardianModuleAsyncOptions): DynamicModule {
    return {
      module: GuardianModule,
      global: true,
      imports: options.imports ?? [],
      providers: [
        {
          provide: GUARDIAN_OPTIONS,
          useFactory: options.useFactory,
          inject: options.inject ?? [],
        },
        pipelineProvider,
        ...guards(options.global),
      ],
      exports: [GUARDIAN_PIPELINE, GUARDIAN_OPTIONS, GuardianGuard],
    };
  }
}
