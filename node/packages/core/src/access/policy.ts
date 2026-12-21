// Política de acceso declarativa y su evaluación. Patrón: composite (hoja / anyOf / allOf) sobre el
// pipeline. Deny por defecto: una política vacía o ausente no deja pasar (el guard exige una
// declaración explícita: permiso, scope, acr, `authenticated` o `@Public`).
import { checkStepUp } from "./acr.js";
import { AccessError, AuthorizationError, StepUpRequiredError } from "./errors.js";
import {
  allPermissionsGranted,
  allResourcePermissionsGranted,
  scopeCovers,
} from "./permissions.js";
import type { GuardianPipeline, GuardianRequest, Principal } from "./pipeline.js";

export interface Requirement {
  /** La identidad debe tener TODOS estos permisos `recurso:acción`. */
  readonly permissions?: readonly string[];
  /**
   * Permisos de RECURSO (catálogo de la API del integrador): TODOS deben estar en el claim
   * `permissions`, con la gramática ampliada (`orders:items:read`). Si se indica `audience`, el token
   * también debe haberse emitido para ese recurso.
   */
  readonly resourcePermissions?: readonly string[];
  /** `aud` que el token debe incluir (el recurso al que se llama). */
  readonly audience?: string;
  readonly scopes?: readonly string[];
  /** `all` (default) o `any` para `scopes`. */
  readonly scopeMatch?: "all" | "any";
  readonly acr?: string;
  /** Antigüedad máxima de la autenticación, en segundos. */
  readonly maxAge?: number;
  /** Solo basta con estar autenticado. */
  readonly authenticated?: boolean;
}

export interface Leaf extends Requirement {
  readonly kind: "leaf";
  /** Tipos de credencial aceptados (sin lista: todos los registrados). */
  readonly accept?: readonly string[];
}
export interface AnyOf {
  readonly kind: "anyOf";
  readonly nodes: readonly PolicyNode[];
}
export interface AllOf {
  readonly kind: "allOf";
  readonly nodes: readonly PolicyNode[];
}
export type PolicyNode = Leaf | AnyOf | AllOf;

export const leaf = (r: Omit<Leaf, "kind"> = {}): Leaf => ({ kind: "leaf", ...r });
export const anyOf = (...nodes: readonly PolicyNode[]): AnyOf => ({ kind: "anyOf", nodes });
export const allOf = (...nodes: readonly PolicyNode[]): AllOf => ({ kind: "allOf", nodes });

/** Una hoja sin ninguna exigencia no autoriza (deny por defecto). */
export function isEmptyLeaf(n: Leaf): boolean {
  return (
    (n.permissions?.length ?? 0) === 0 &&
    (n.resourcePermissions?.length ?? 0) === 0 &&
    (n.scopes?.length ?? 0) === 0 &&
    n.acr === undefined &&
    n.maxAge === undefined &&
    n.authenticated !== true
  );
}

/** `aud` del token (cadena o lista); vacío si la credencial no lo lleva (API key, GRS). */
function audienceOf(principal: Principal): readonly string[] {
  const aud = principal.claims.aud;
  if (typeof aud === "string") return [aud];
  return Array.isArray(aud) ? aud.filter((a): a is string => typeof a === "string") : [];
}

/** Aplica una hoja a una identidad ya autenticada. */
export function authorize(principal: Principal, need: Requirement, nowSeconds: number): void {
  if (need.permissions !== undefined && need.permissions.length > 0) {
    if (!allPermissionsGranted(principal.permissions, need.permissions)) {
      throw new AuthorizationError("PERMISSION_DENIED");
    }
  }
  if (need.audience !== undefined && !audienceOf(principal).includes(need.audience)) {
    throw new AuthorizationError("AUDIENCE_MISMATCH");
  }
  if (need.resourcePermissions !== undefined && need.resourcePermissions.length > 0) {
    if (!allResourcePermissionsGranted(principal.permissions, need.resourcePermissions)) {
      throw new AuthorizationError("PERMISSION_DENIED");
    }
  }
  if (need.scopes !== undefined && need.scopes.length > 0) {
    const covered = (s: string): boolean => scopeCovers(principal.scopes, s);
    const ok = need.scopeMatch === "any" ? need.scopes.some(covered) : need.scopes.every(covered);
    if (!ok) throw new AuthorizationError("SCOPE_MISSING");
  }
  if (need.acr !== undefined || need.maxAge !== undefined) {
    const verdict = checkStepUp(principal, need, nowSeconds);
    if (verdict !== "ok") throw new StepUpRequiredError(verdict, need.acr, need.maxAge);
  }
}

/** Prioridad al elegir qué error informar cuando ninguna alternativa de `anyOf` pasó. */
function weight(e: AccessError): number {
  if (e instanceof StepUpRequiredError) return 4;
  if (e instanceof AuthorizationError) return 3;
  if (e.status === 503) return 2;
  return 1;
}

export async function evaluatePolicy(
  pipeline: GuardianPipeline,
  request: GuardianRequest,
  node: PolicyNode,
): Promise<Principal> {
  switch (node.kind) {
    case "leaf": {
      if (isEmptyLeaf(node)) throw new AuthorizationError("NO_POLICY_DECLARED");
      const principal = await pipeline.authenticate(request, node.accept);
      authorize(principal, node, pipeline.nowSeconds());
      return principal;
    }
    case "allOf": {
      const [head, ...tail] = node.nodes;
      if (head === undefined) throw new AuthorizationError("NO_POLICY_DECLARED");
      const principal = await evaluatePolicy(pipeline, request, head);
      for (const child of tail) await evaluatePolicy(pipeline, request, child);
      return principal;
    }
    case "anyOf": {
      let worst: AccessError | undefined;
      for (const child of node.nodes) {
        try {
          return await evaluatePolicy(pipeline, request, child);
        } catch (e) {
          if (!(e instanceof AccessError)) throw e;
          if (worst === undefined || weight(e) > weight(worst)) worst = e;
        }
      }
      throw worst ?? new AuthorizationError("NO_POLICY_DECLARED");
    }
  }
}
