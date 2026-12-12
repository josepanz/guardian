// Parámetros de una solicitud OAuth (query o form). Patrón: value object validado en el borde —
// todo valor debe ser una cadena única; un parámetro repetido, anidado o no textual es
// `invalid_request` (RFC 6749 §3.1: los parámetros NO deben repetirse). No se refleja el valor.
import { OAuthError } from "../../common/oauth/oauth-error";

export class OAuthParams {
  private constructor(private readonly values: ReadonlyMap<string, string>) {}

  static from(raw: unknown): OAuthParams {
    if (raw === undefined || raw === null) return new OAuthParams(new Map());
    if (typeof raw !== "object" || Array.isArray(raw)) {
      throw new OAuthError("invalid_request", { reason: "PARAMS_NOT_OBJECT" });
    }
    const map = new Map<string, string>();
    for (const [name, value] of Object.entries(raw)) {
      if (typeof value !== "string") {
        throw new OAuthError("invalid_request", { reason: "PARAM_NOT_SCALAR" });
      }
      if (value !== "") map.set(name, value);
    }
    return new OAuthParams(map);
  }

  static fromRecord(record: Readonly<Record<string, string>>): OAuthParams {
    return OAuthParams.from(record);
  }

  get(name: string): string | undefined {
    return this.values.get(name);
  }

  require(name: string): string {
    const v = this.values.get(name);
    if (v === undefined) throw new OAuthError("invalid_request", { reason: `MISSING_${name}` });
    return v;
  }

  has(name: string): boolean {
    return this.values.has(name);
  }

  toRecord(): Record<string, string> {
    return Object.fromEntries(this.values);
  }
}

/** Lista de scopes de una cadena separada por espacios (sin duplicados, orden estable). */
export function parseScopes(scope: string | undefined): string[] {
  return [...new Set((scope ?? "").split(" ").filter((s) => s !== ""))];
}

/** `true` si todos los de `requested` están en `allowed`. */
export function isSubset(requested: readonly string[], allowed: readonly string[]): boolean {
  return requested.every((s) => allowed.includes(s));
}
