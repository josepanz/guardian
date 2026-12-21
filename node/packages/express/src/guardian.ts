// Middlewares de Express sobre el MISMO pipeline que el guard de NestJS (extractor -> verifier ->
// resolver). Patrón: factory que devuelve middlewares por ruta; cada uno evalúa una política con
// deny por defecto (una política vacía deniega) y falla cerrado ante cualquier error. Sin
// credenciales configuradas, `createGuardian` lanza al construirse.
import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  AccessError,
  GuardianPipeline,
  allOf as coreAllOf,
  anyOf as coreAnyOf,
  checkAccess,
  guardianRequestFrom,
  leaf,
  parseAllowedClients,
  parseGuardianMode,
  routeLabel,
  type GuardianLog,
  type GuardianMode,
  type Leaf,
  type PipelineOptions,
  type PolicyNode,
} from "@josepanz/guardian-core";
import { setPrincipal } from "./principal.js";
import { deny } from "./respond.js";

export type Alternative = Omit<Leaf, "kind">;
type NonEmpty<T> = readonly [T, ...T[]];

export interface GuardianOptions extends PipelineOptions {
  /**
   * `off` | `shadow` | `enforce` (default `enforce`, el comportamiento de siempre). `shadow` verifica
   * y registra sin rechazar nunca; `off` no verifica ni expone principal. Inválido: lanza al armar.
   */
  readonly mode?: GuardianMode;
  /** Destino de los eventos de `shadow` (default: una línea JSON por evento en stderr). */
  readonly log?: GuardianLog;
}

/** Ajustes por ruta; se aplican con `guardian.with(...)`. */
export interface RouteOptions {
  /** Reemplaza el modo global solo para los middlewares de esta variante. */
  readonly mode?: GuardianMode;
  /**
   * Clientes M2M (`clientId`) que pueden llamar. Lista vacía = nadie (fallo cerrado). En `enforce`
   * responde 403 genérico; en `shadow` registra y deja pasar. Una entrada inválida lanza al armar.
   */
  readonly allowedClients?: readonly string[];
}

export interface Guardian {
  readonly pipeline: GuardianPipeline;
  /**
   * Variante con modo y/o clientes permitidos propios:
   * `app.get("/r", g.with({ allowedClients: ["svc-a"] }).requireScopes("x:y"), handler)`.
   */
  with(route: RouteOptions): Guardian;
  /** Middleware genérico para una política ya armada. */
  protect(policy: PolicyNode): RequestHandler;
  /** Basta con estar autenticado (con cualquier credencial registrada, o las indicadas). */
  authenticated(accept?: NonEmpty<string>): RequestHandler;
  requirePermissions(...permissions: NonEmpty<string>): RequestHandler;
  /**
   * Permisos del catálogo de un RECURSO (API del integrador): el token debe haberse emitido para
   * `audience` (`aud`) y llevar TODOS los permisos (`orders:items:read`, comodín final `orders:*`).
   */
  requireResourcePermissions(audience: string, ...permissions: NonEmpty<string>): RequestHandler;
  requireScopes(...scopes: NonEmpty<string>): RequestHandler;
  requireAnyScope(...scopes: NonEmpty<string>): RequestHandler;
  /** Step-up RFC 9470: `acr` mínimo y/o autenticación reciente. */
  requireAcr(acr: string, maxAge?: number): RequestHandler;
  /** Acepta la identidad que cumpla ALGUNA alternativa (usuario o cliente). */
  anyOf(...alternatives: NonEmpty<Alternative>): RequestHandler;
  allOf(...alternatives: NonEmpty<Alternative>): RequestHandler;
}

export function createGuardian(options: GuardianOptions): Guardian {
  const pipeline = new GuardianPipeline(options);
  return build(pipeline, parseGuardianMode(options.mode), undefined, options.log);
}

function build(
  pipeline: GuardianPipeline,
  mode: GuardianMode,
  allowedClients: readonly string[] | undefined,
  log: GuardianLog | undefined,
): Guardian {
  const protect =
    (policy: PolicyNode): RequestHandler =>
    (req: Request, res: Response, next: NextFunction): void => {
      const g = guardianRequestFrom(req);
      checkAccess({
        pipeline,
        request: g,
        policy,
        mode,
        allowedClients,
        route: routeLabel(g.method, g.target, templateOf(req)),
        log,
      }).then(
        (principal) => {
          if (principal !== undefined) setPrincipal(req, principal);
          next();
        },
        (e: unknown) => {
          if (e instanceof AccessError) deny(res, e);
          else next(e);
        },
      );
    };

  return {
    pipeline,
    with: (route) =>
      build(
        pipeline,
        route.mode === undefined ? mode : parseGuardianMode(route.mode),
        route.allowedClients === undefined
          ? allowedClients
          : parseAllowedClients(route.allowedClients),
        log,
      ),
    protect,
    authenticated: (accept) =>
      protect(leaf({ authenticated: true, ...(accept === undefined ? {} : { accept }) })),
    requirePermissions: (...permissions) => protect(leaf({ permissions })),
    requireResourcePermissions: (audience, ...permissions) =>
      protect(leaf({ audience, resourcePermissions: permissions })),
    requireScopes: (...scopes) => protect(leaf({ scopes })),
    requireAnyScope: (...scopes) => protect(leaf({ scopes, scopeMatch: "any" })),
    requireAcr: (acr, maxAge) =>
      protect(leaf({ acr, ...(maxAge === undefined ? {} : { maxAge }) })),
    anyOf: (...alternatives) => protect(coreAnyOf(...alternatives.map((a) => leaf(a)))),
    allOf: (...alternatives) => protect(coreAllOf(...alternatives.map((a) => leaf(a)))),
  };
}

/** Plantilla de la ruta (`/orders/:id`) si Express la expone; evita ids reales en los logs. */
function templateOf(req: Request): string | undefined {
  const route = (req as { route?: { path?: unknown } }).route;
  return typeof route?.path === "string" ? route.path : undefined;
}
