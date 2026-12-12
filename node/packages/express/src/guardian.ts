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
  evaluatePolicy,
  guardianRequestFrom,
  leaf,
  type Leaf,
  type PipelineOptions,
  type PolicyNode,
} from "@josepanz/guardian-core";
import { setPrincipal } from "./principal.js";
import { deny } from "./respond.js";

export type Alternative = Omit<Leaf, "kind">;
type NonEmpty<T> = readonly [T, ...T[]];

export interface Guardian {
  readonly pipeline: GuardianPipeline;
  /** Middleware genérico para una política ya armada. */
  protect(policy: PolicyNode): RequestHandler;
  /** Basta con estar autenticado (con cualquier credencial registrada, o las indicadas). */
  authenticated(accept?: NonEmpty<string>): RequestHandler;
  requirePermissions(...permissions: NonEmpty<string>): RequestHandler;
  requireScopes(...scopes: NonEmpty<string>): RequestHandler;
  requireAnyScope(...scopes: NonEmpty<string>): RequestHandler;
  /** Step-up RFC 9470: `acr` mínimo y/o autenticación reciente. */
  requireAcr(acr: string, maxAge?: number): RequestHandler;
  /** Acepta la identidad que cumpla ALGUNA alternativa (usuario o cliente). */
  anyOf(...alternatives: NonEmpty<Alternative>): RequestHandler;
  allOf(...alternatives: NonEmpty<Alternative>): RequestHandler;
}

export function createGuardian(options: PipelineOptions): Guardian {
  const pipeline = new GuardianPipeline(options);

  const protect =
    (policy: PolicyNode): RequestHandler =>
    (req: Request, res: Response, next: NextFunction): void => {
      evaluatePolicy(pipeline, guardianRequestFrom(req), policy).then(
        (principal) => {
          setPrincipal(req, principal);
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
    protect,
    authenticated: (accept) =>
      protect(leaf({ authenticated: true, ...(accept === undefined ? {} : { accept }) })),
    requirePermissions: (...permissions) => protect(leaf({ permissions })),
    requireScopes: (...scopes) => protect(leaf({ scopes })),
    requireAnyScope: (...scopes) => protect(leaf({ scopes, scopeMatch: "any" })),
    requireAcr: (acr, maxAge) =>
      protect(leaf({ acr, ...(maxAge === undefined ? {} : { maxAge }) })),
    anyOf: (...alternatives) => protect(coreAnyOf(...alternatives.map((a) => leaf(a)))),
    allOf: (...alternatives) => protect(coreAllOf(...alternatives.map((a) => leaf(a)))),
  };
}
