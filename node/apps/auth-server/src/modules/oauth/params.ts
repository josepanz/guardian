// Parámetros de una solicitud OAuth (query o form). Patrón: value object validado en el borde —
// todo valor debe ser una cadena única; un parámetro repetido, anidado o no textual es
// `invalid_request` (RFC 6749 §3.1: los parámetros NO deben repetirse). No se refleja el valor.
// Única excepción, explícita por llamada (`repeatable`): token-exchange admite `audience` y
// `resource` repetidos (RFC 8693 §2.1), con tope `MAX_REPEATED_VALUES` por parámetro.
import { OAuthError } from "../../common/oauth/oauth-error";

/** Tope de valores de un parámetro repetible (el total de destinos lo acota además quien lo usa). */
export const MAX_REPEATED_VALUES = 10;

export interface OAuthParamsOptions {
  /** Parámetros que pueden repetirse en ESTA solicitud; el resto sigue rechazando repetidos. */
  readonly repeatable?: readonly string[];
}

export class OAuthParams {
  private constructor(
    private readonly values: ReadonlyMap<string, string>,
    private readonly lists: ReadonlyMap<string, readonly string[]> = new Map(),
  ) {}

  static from(raw: unknown, options: OAuthParamsOptions = {}): OAuthParams {
    if (raw === undefined || raw === null) return new OAuthParams(new Map());
    if (typeof raw !== "object" || Array.isArray(raw)) {
      throw new OAuthError("invalid_request", { reason: "PARAMS_NOT_OBJECT" });
    }
    const repeatable = options.repeatable ?? [];
    const map = new Map<string, string>();
    const lists = new Map<string, string[]>();
    for (const [name, value] of Object.entries(raw)) {
      if (Array.isArray(value) && repeatable.includes(name)) {
        lists.set(name, repeatedValues(value));
        continue;
      }
      if (typeof value !== "string") {
        throw new OAuthError("invalid_request", { reason: "PARAM_NOT_SCALAR" });
      }
      if (value !== "") map.set(name, value);
    }
    return new OAuthParams(map, lists);
  }

  static fromRecord(record: Readonly<Record<string, string>>): OAuthParams {
    return OAuthParams.from(record);
  }

  /**
   * Valor único. Si el parámetro llegó repetido (solo posible con `repeatable`) falla cerrado con
   * `invalid_request`: quien acepta varios valores debe leerlos con `getAll`.
   */
  get(name: string): string | undefined {
    if (this.lists.has(name)) {
      throw new OAuthError("invalid_request", { reason: `REPEATED_${name}` });
    }
    return this.values.get(name);
  }

  /** Todos los valores (uno o varios) del parámetro, en el orden recibido; vacío si no vino. */
  getAll(name: string): readonly string[] {
    const list = this.lists.get(name);
    if (list !== undefined) return list;
    const v = this.values.get(name);
    return v === undefined ? [] : [v];
  }

  require(name: string): string {
    const v = this.get(name);
    if (v === undefined) throw new OAuthError("invalid_request", { reason: `MISSING_${name}` });
    return v;
  }

  has(name: string): boolean {
    return this.values.has(name) || this.lists.has(name);
  }

  toRecord(): Record<string, string> {
    if (this.lists.size > 0) {
      throw new OAuthError("invalid_request", { reason: "REPEATED_PARAMS" });
    }
    return Object.fromEntries(this.values);
  }
}

/** Valores de un parámetro repetible: cadenas no vacías, distintas, como mucho `MAX_REPEATED_VALUES`. */
function repeatedValues(raw: readonly unknown[]): string[] {
  if (raw.length > MAX_REPEATED_VALUES) {
    throw new OAuthError("invalid_request", { reason: "PARAM_TOO_MANY_VALUES" });
  }
  const out: string[] = [];
  for (const v of raw) {
    if (typeof v !== "string") {
      throw new OAuthError("invalid_request", { reason: "PARAM_NOT_SCALAR" });
    }
    if (v === "") throw new OAuthError("invalid_request", { reason: "PARAM_EMPTY_VALUE" });
    if (out.includes(v))
      throw new OAuthError("invalid_request", { reason: "PARAM_DUPLICATE_VALUE" });
    out.push(v);
  }
  return out;
}

/** Lista de scopes de una cadena separada por espacios (sin duplicados, orden estable). */
export function parseScopes(scope: string | undefined): string[] {
  return [...new Set((scope ?? "").split(" ").filter((s) => s !== ""))];
}

/** `true` si todos los de `requested` están en `allowed`. */
export function isSubset(requested: readonly string[], allowed: readonly string[]): boolean {
  return requested.every((s) => allowed.includes(s));
}
