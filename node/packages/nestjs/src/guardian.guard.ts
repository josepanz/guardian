// `GuardianGuard`: el ÚNICO guard. Recorre el registry del pipeline (extractor -> verifier ->
// resolver) y aplica la política declarada con deny por defecto. Patrón: guard + metadata. Agregar
// un tipo de credencial es registrar otro `RegisteredCredential` en el módulo; este guard no cambia.
// Los errores hacia afuera son genéricos (401/403/503) y el desafío RFC 9470 va en `WWW-Authenticate`.
import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import {
  AccessError,
  evaluatePolicy,
  guardianRequestFrom,
  leaf,
  type GuardianPipeline,
  type Leaf,
  type NodeRequestLike,
  type PolicyNode,
} from "@josepanz/guardian-core";
import {
  ACCEPT_KEY,
  ACR_KEY,
  AUTHENTICATED_KEY,
  IS_PUBLIC_KEY,
  PERMISSIONS_KEY,
  POLICY_KEY,
  SCOPES_KEY,
  setPrincipal,
} from "./decorators.js";
import { GUARDIAN_PIPELINE } from "./tokens.js";

interface Res {
  setHeader(name: string, value: string): unknown;
}

/** Traduce un `AccessError` del core a la excepción HTTP de Nest (cuerpo genérico). */
export function toHttpException(e: AccessError, res?: Res): Error {
  if (e.wwwAuthenticate !== undefined) res?.setHeader("WWW-Authenticate", e.wwwAuthenticate);
  if (e.status === 403) return new ForbiddenException();
  if (e.status === 503) return new ServiceUnavailableException();
  return new UnauthorizedException();
}

@Injectable()
export class GuardianGuard implements CanActivate {
  constructor(
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(GUARDIAN_PIPELINE) private readonly pipeline: GuardianPipeline,
  ) {}

  /** Política de la ruta: la explícita (`@Policy`/`anyOf`) o la que arman los decorators simples. */
  private policyOf(context: ExecutionContext): PolicyNode {
    const targets = [context.getHandler(), context.getClass()];
    const r = this.reflector;
    const explicit = r.getAllAndOverride<PolicyNode | undefined>(POLICY_KEY, targets);
    if (explicit !== undefined) return explicit;
    const scopes = r.getAllAndOverride<
      { scopes: readonly string[]; match: "all" | "any" } | undefined
    >(SCOPES_KEY, targets);
    const acr = r.getAllAndOverride<{ acr: string; maxAge: number | undefined } | undefined>(
      ACR_KEY,
      targets,
    );
    const accept = r.getAllAndOverride<readonly string[] | undefined>(ACCEPT_KEY, targets);
    const permissions = r.getAllAndOverride<readonly string[] | undefined>(
      PERMISSIONS_KEY,
      targets,
    );
    return leaf({
      ...(accept === undefined ? {} : { accept }),
      ...(permissions === undefined ? {} : { permissions }),
      ...(scopes === undefined ? {} : { scopes: scopes.scopes, scopeMatch: scopes.match }),
      ...(acr === undefined ? {} : { acr: acr.acr }),
      ...(acr?.maxAge === undefined ? {} : { maxAge: acr.maxAge }),
      ...(r.getAllAndOverride<boolean | undefined>(AUTHENTICATED_KEY, targets) === true
        ? { authenticated: true }
        : {}),
    } satisfies Omit<Leaf, "kind">);
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean | undefined>(IS_PUBLIC_KEY, targets) === true) {
      return true;
    }
    const http = context.switchToHttp();
    const req = http.getRequest<NodeRequestLike>();
    try {
      const principal = await evaluatePolicy(
        this.pipeline,
        guardianRequestFrom(req),
        this.policyOf(context),
      );
      setPrincipal(req, principal);
      return true;
    } catch (e) {
      if (e instanceof AccessError) throw toHttpException(e, http.getResponse<Res>());
      throw e;
    }
  }
}
