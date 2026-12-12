// ABAC liviano. Patrón: evaluador puro de condiciones sobre una asignación de permiso — claves
// soportadas: `tenantId` (tenant público al que se limita), `ownerId` (`"self"` o un id público:
// el dueño del recurso debe ser ese) e `ipRange` (CIDR o lista de CIDR). TODAS las condiciones
// presentes deben cumplirse. Sin condiciones, el permiso es incondicional. Fallo cerrado: una
// condición desconocida, de tipo inválido o sin dato en el contexto deniega.
import { ipInAnyCidr, isValidCidr } from "../../common/net/cidr";

export interface PolicyContext {
  readonly tenantPublicId: string;
  /** Quién actúa. */
  readonly subjectPublicId: string;
  /** Dueño del recurso tocado (p. ej. el `:userId` de la ruta), si aplica. */
  readonly ownerPublicId?: string | undefined;
  /** IP real de la request. */
  readonly ip?: string | undefined;
}

const KNOWN = new Set(["tenantId", "ownerId", "ipRange"]);

export class PolicyEvaluator {
  /** Valida la FORMA de las condiciones al guardarlas (claves conocidas, tipos y CIDR válidos). */
  isValid(conditions: unknown): conditions is Record<string, string | string[]> {
    if (typeof conditions !== "object" || conditions === null || Array.isArray(conditions)) {
      return false;
    }
    const c = conditions as Readonly<Record<string, unknown>>;
    return Object.entries(c).every(([key, value]) => {
      if (key === "tenantId" || key === "ownerId") return typeof value === "string" && value !== "";
      if (key !== "ipRange") return false;
      const list = typeof value === "string" ? [value] : value;
      return (
        Array.isArray(list) &&
        list.length > 0 &&
        list.length <= 50 &&
        list.every((r) => typeof r === "string" && isValidCidr(r))
      );
    });
  }

  allows(conditions: unknown, ctx: PolicyContext): boolean {
    if (conditions === null || conditions === undefined) return true;
    if (typeof conditions !== "object" || Array.isArray(conditions)) return false;
    const c = conditions as Readonly<Record<string, unknown>>;
    if (Object.keys(c).some((k) => !KNOWN.has(k))) return false;
    if ("tenantId" in c && (typeof c.tenantId !== "string" || c.tenantId !== ctx.tenantPublicId)) {
      return false;
    }
    if ("ownerId" in c) {
      const owner = c.ownerId === "self" ? ctx.subjectPublicId : c.ownerId;
      if (typeof owner !== "string" || ctx.ownerPublicId === undefined) return false;
      if (owner !== ctx.ownerPublicId) return false;
    }
    if ("ipRange" in c) {
      const ranges: unknown = c.ipRange;
      const list = typeof ranges === "string" ? [ranges] : ranges;
      if (!Array.isArray(list) || !list.every((r): r is string => typeof r === "string")) {
        return false;
      }
      if (!ipInAnyCidr(ctx.ip, list)) return false;
    }
    return true;
  }
}
