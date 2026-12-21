// Reglas puras de los recursos (APIs) del integrador y de sus permisos (oleada 18b). Patrón: funciones
// sin E/S con razones cerradas (nombres de campo, nunca el valor recibido) y la selección de permisos
// de un token, aislada para probarla sin base.
import { isValidAudience } from "../admin/oauth-client-rules";
import { parseScopes } from "../oauth/params";

/** Clave de un permiso de recurso: `orders:read`, `orders:items:*`. Máx. 4 segmentos, sin mayúsculas. */
export const RESOURCE_PERMISSION_KEY = /^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$/;
/** Tope del catálogo de un recurso: acota el claim `permissions` del token (≤ 200 entradas). */
export const MAX_PERMISSIONS_PER_RESOURCE = 200;
export const MAX_DESCRIPTION_LENGTH = 200;
export const DESCRIPTION_LANGS = ["es", "en", "pt"] as const;

export type PermissionDescription = Partial<Record<(typeof DESCRIPTION_LANGS)[number], string>>;

export const isValidResourceIdentifier = (raw: string): boolean => isValidAudience(raw);

export function isValidResourcePermissionKey(key: string): boolean {
  // `*` solo como último segmento y entero (`orders:*`): en otro lugar no tiene semántica.
  if (!RESOURCE_PERMISSION_KEY.test(key)) return false;
  const parts = key.split(":");
  const last = parts.at(-1) ?? "";
  return parts.slice(0, -1).every((p) => !p.includes("*")) && (last === "*" || !last.includes("*"));
}

/** `null` si es válida; si no, `description`. Solo `es`/`en`/`pt`, texto plano acotado. */
export function descriptionProblem(value: unknown): "description" | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) return "description";
  for (const [lang, text] of Object.entries(value)) {
    if (!(DESCRIPTION_LANGS as readonly string[]).includes(lang)) return "description";
    if (typeof text !== "string" || text.length === 0 || text.length > MAX_DESCRIPTION_LENGTH) {
      return "description";
    }
  }
  return null;
}

export function normalizeDescription(value: unknown): PermissionDescription | null {
  if (value === undefined || value === null) return null;
  const out: PermissionDescription = {};
  for (const lang of DESCRIPTION_LANGS) {
    const text = (value as Record<string, unknown>)[lang];
    if (typeof text === "string") out[lang] = text;
  }
  return Object.keys(out).length === 0 ? null : out;
}

export interface TokenPermissionInput {
  /** Claves vivas del catálogo del recurso. */
  readonly catalog: readonly string[];
  /**
   * Claves asignadas: a los roles del usuario o, en M2M, al cliente (20e). `undefined` = sin asignación
   * conocida: rigen solo los scopes pedidos (compatibilidad de la función pura; el servicio ya no lo usa).
   */
  readonly granted: readonly string[] | undefined;
  /** `scope` del token. */
  readonly scope: string;
}

/**
 * Permisos del claim `permissions`: intersección de lo asignado (o, en M2M, de los scopes del
 * cliente) con el catálogo del recurso. Si el `scope` pedido nombra permisos del catálogo, el claim
 * se acota a ellos (un cliente puede pedir menos de lo que el usuario tiene, nunca más). Orden
 * estable. Nunca incluye una clave fuera del catálogo.
 */
export function tokenPermissions(i: TokenPermissionInput): string[] {
  const catalog = new Set(i.catalog);
  const requested = parseScopes(i.scope).filter((s) => catalog.has(s));
  const pool = i.granted === undefined ? requested : i.granted.filter((k) => catalog.has(k));
  const narrowed =
    i.granted !== undefined && requested.length > 0
      ? pool.filter((k) => requested.includes(k))
      : pool;
  return [...new Set(narrowed)].sort();
}
